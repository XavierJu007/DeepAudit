"""Wave 12B tests: Cross-Service RPC/MQ/K8s Call-Chain Bridges & Tier A++ Auth PoC Harness."""

from __future__ import annotations

import ast
import sys
from pathlib import Path

from app.services.audit_engine.auth_poc_harness import (
    build_authenticated_poc_steps,
    detect_auth_bootstrap,
)
from app.services.audit_engine.blackboard.models import CandidateFinding, EvidenceStep
from app.services.audit_engine.call_chain_bridges import (
    apply_cross_service_bridges,
    parse_proto_services,
    scan_infra_manifests,
)
from app.services.audit_engine.call_chain_bridges import cross_service_bridges as csb
from app.services.audit_engine.call_chain_engine import CallSupergraph
from app.services.audit_engine.intelligence import CodeIndex
from app.services.audit_engine.poc_template_synthesizer import (
    extract_curl_and_http,
    synthesize_static_verification_template,
)


def _write_repo(root: Path, files: dict[str, str]) -> None:
    for rel, content in files.items():
        path = root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")


def _build_graph(tmp_path: Path, files: dict[str, str]) -> tuple[CallSupergraph, CodeIndex]:
    repo = tmp_path / "repo"
    repo.mkdir(parents=True, exist_ok=True)
    _write_repo(repo, files)
    index = CodeIndex(repo)
    index.build()
    graph = CallSupergraph.from_code_index(index)
    return graph, index


# =====================================================================
# Architecture Invariant: cross_service_bridges is strictly stdlib-only
# =====================================================================


def test_cross_service_bridges_is_strictly_stdlib_only() -> None:
    src_path = Path(csb.__file__).resolve()
    pkg_dir = src_path.with_name("cross_service_pkg")
    pkg_files = sorted(pkg_dir.rglob("*.py"))
    assert pkg_files, f"Expected implementation modules in {pkg_dir}"
    stdlib_names = set(sys.stdlib_module_names) | {"__future__"}
    for path, allow_relative in ((src_path, False), *((p, True) for p in pkg_files)):
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    top = alias.name.split(".", 1)[0]
                    assert top in stdlib_names, f"Non-stdlib import {alias.name!r} in {path.name}"
            elif isinstance(node, ast.ImportFrom):
                if node.level > 0:
                    assert allow_relative, f"Relative import forbidden in {path.name}:{node.lineno}"
                    max_level = len(path.relative_to(pkg_dir).parts)
                    assert node.level <= max_level, (
                        f"Relative import escapes {pkg_dir.name} in {path.name}:{node.lineno}"
                    )
                    continue
                top = (node.module or "").split(".", 1)[0]
                assert top in stdlib_names, f"Non-stdlib from-import {node.module!r} in {path.name}"
    assert callable(apply_cross_service_bridges)


# =====================================================================
# Family 1: Spring Cloud OpenFeign
# =====================================================================


def test_spring_openfeign_positive_chain_and_negative_controls(tmp_path: Path) -> None:
    pos_dir = tmp_path / "pos"
    graph, index = _build_graph(
        pos_dir,
        {
            "gateway-svc/src/main/java/com/acme/GatewayController.java": (
                "package com.acme;\n"
                "import org.springframework.beans.factory.annotation.Autowired;\n"
                "import org.springframework.web.bind.annotation.*;\n"
                "@RestController\n"
                '@RequestMapping("/gateway")\n'
                "public class GatewayController {\n"
                "    @Autowired\n"
                "    private ReportFeignClient reportClient;\n"
                '    @GetMapping("/run")\n'
                '    public String trigger(@RequestParam("cmd") String cmd) {\n'
                '        return reportClient.executeReport("r1", cmd);\n'
                "    }\n"
                "}\n"
            ),
            "feign-api/src/main/java/com/acme/ReportFeignClient.java": (
                "package com.acme;\n"
                "import org.springframework.cloud.openfeign.FeignClient;\n"
                "import org.springframework.web.bind.annotation.*;\n"
                '@FeignClient(name = "report-service", path = "/internal/reports")\n'
                "public interface ReportFeignClient {\n"
                '    @GetMapping("/exec/{id}")\n'
                '    String executeReport(@PathVariable("id") String id, @RequestParam("cmd") String cmd);\n'
                "}\n"
            ),
            "report-service/src/main/java/com/acme/ReportProviderController.java": (
                "package com.acme;\n"
                "import org.springframework.web.bind.annotation.*;\n"
                "@RestController\n"
                '@RequestMapping("/internal/reports")\n'
                "public class ReportProviderController {\n"
                '    @GetMapping("/exec/{reportId}")\n'
                "    public String runReport(@PathVariable String reportId, @RequestParam String cmd) throws Exception {\n"
                "        Runtime.getRuntime().exec(cmd);\n"
                '        return "ok";\n'
                "    }\n"
                "}\n"
            ),
        },
    )
    try:
        trace = graph.trace_symbol(
            "trigger",
            "gateway-svc/src/main/java/com/acme/GatewayController.java",
            direction="outgoing",
        )
        assert trace["found"]
        assert "rpc_call" in trace["edge_kinds"]
        assert any(
            e["edge_kind"] == "rpc_call" and "feign:GET /internal/reports/exec/{id}" in e["detail"]
            for e in trace["edges"]
        )
        assert any(
            n["file_path"] == "report-service/src/main/java/com/acme/ReportProviderController.java"
            for n in trace["nodes"]
        )

        sinks = graph.discover_builtin_sinks()
        chains = graph.trace_multi_hop_chains(
            [
                {
                    "file_path": "gateway-svc/src/main/java/com/acme/GatewayController.java",
                    "line": 10,
                    "symbol": "trigger",
                }
            ],
            sinks,
        )
        assert any(
            "rpc_call" in c.edge_kinds
            and c.entrypoint_file.endswith("GatewayController.java")
            and c.sink_file.endswith("ReportProviderController.java")
            for c in chains
        )
        meta = graph._bridge_metadata.get("cross_service_bridges", [])
        assert any(m["family"] == "spring_feign" for m in meta)
        assert all(not str(m["src_file"]).startswith("/") for m in meta)
    finally:
        index.close()

    # Negative controls: commented-out @FeignClient + HTTP method mismatch (POST vs GET)
    neg_dir = tmp_path / "neg"
    neg_graph, neg_index = _build_graph(
        neg_dir,
        {
            "client/CommentedFeignClient.java": (
                "package com.acme;\n"
                "import org.springframework.web.bind.annotation.*;\n"
                '// @FeignClient(name = "report-service", path = "/internal/reports")\n'
                "public interface CommentedFeignClient {\n"
                '    @GetMapping("/exec/{id}")\n'
                "    String executeReport(String id);\n"
                "}\n"
            ),
            "client/MismatchFeignClient.java": (
                "package com.acme;\n"
                "import org.springframework.cloud.openfeign.FeignClient;\n"
                "import org.springframework.web.bind.annotation.*;\n"
                '@FeignClient(name = "report-service", path = "/internal/reports")\n'
                "public interface MismatchFeignClient {\n"
                '    @PostMapping("/exec/{id}")\n'
                "    String executeReport(String id);\n"
                "}\n"
            ),
            "provider/ReportProviderController.java": (
                "package com.acme;\n"
                "import org.springframework.web.bind.annotation.*;\n"
                "@RestController\n"
                '@RequestMapping("/internal/reports")\n'
                "public class ReportProviderController {\n"
                '    @GetMapping("/exec/{reportId}")\n'
                "    public String runReport(String reportId) {\n"
                '        return "ok";\n'
                "    }\n"
                "}\n"
            ),
        },
    )
    try:
        rpc_edges = [
            e for elist in neg_graph.out_edges.values() for e in elist if e.edge_kind == "rpc_call"
        ]
        assert rpc_edges == []
    finally:
        neg_index.close()


# =====================================================================
# Family 2: Apache Dubbo
# =====================================================================


def test_apache_dubbo_positive_and_version_comment_negative_controls(tmp_path: Path) -> None:
    pos_dir = tmp_path / "pos"
    graph, index = _build_graph(
        pos_dir,
        {
            "api/OrderRpcService.java": (
                "package com.acme.api;\n"
                "public interface OrderRpcService {\n"
                "    String runJob(String script);\n"
                "}\n"
            ),
            "consumer/OrderGateway.java": (
                "package com.acme.web;\n"
                "import com.acme.api.OrderRpcService;\n"
                "import org.apache.dubbo.config.annotation.DubboReference;\n"
                "import org.springframework.web.bind.annotation.*;\n"
                "@RestController\n"
                "public class OrderGateway {\n"
                '    @DubboReference(version = "1.0.0", group = "core")\n'
                "    private OrderRpcService orderRpc;\n"
                '    @PostMapping("/api/orders/run")\n'
                "    public String run(@RequestParam String script) {\n"
                "        return orderRpc.runJob(script);\n"
                "    }\n"
                "}\n"
            ),
            "provider/OrderRpcServiceImpl.java": (
                "package com.acme.provider;\n"
                "import com.acme.api.OrderRpcService;\n"
                "import org.apache.dubbo.config.annotation.DubboService;\n"
                '@DubboService(version = "1.0.0", group = "core")\n'
                "public class OrderRpcServiceImpl implements OrderRpcService {\n"
                "    @Override\n"
                "    public String runJob(String script) {\n"
                "        try { Runtime.getRuntime().exec(script); } catch (Exception e) {}\n"
                '        return "done";\n'
                "    }\n"
                "}\n"
            ),
        },
    )
    try:
        trace = graph.trace_symbol("run", "consumer/OrderGateway.java", direction="outgoing")
        assert trace["found"]
        assert "rpc_call" in trace["edge_kinds"]
        assert any(
            e["edge_kind"] == "rpc_call" and "dubbo:OrderRpcService.runJob@1.0.0" in e["detail"]
            for e in trace["edges"]
        )
        sinks = graph.discover_builtin_sinks()
        chains = graph.trace_multi_hop_chains(
            [{"file_path": "consumer/OrderGateway.java", "line": 10, "symbol": "run"}],
            sinks,
        )
        assert any("rpc_call" in c.edge_kinds for c in chains)
    finally:
        index.close()

    # Also verify legacy @Reference -> @Service (Dubbo 2.x)
    legacy_dir = tmp_path / "legacy_dubbo"
    leg_graph, leg_index = _build_graph(
        legacy_dir,
        {
            "consumer/LegacyConsumer.java": (
                "package com.acme;\n"
                "import org.apache.dubbo.config.annotation.Reference;\n"
                "public class LegacyConsumer {\n"
                "    @Reference\n"
                "    private LegacyRpcService svc;\n"
                "    public String call(String x) { return svc.exec(x); }\n"
                "}\n"
            ),
            "provider/LegacyRpcServiceImpl.java": (
                "package com.acme;\n"
                "import org.apache.dubbo.config.annotation.Service;\n"
                "@Service\n"
                "public class LegacyRpcServiceImpl implements LegacyRpcService {\n"
                "    public String exec(String x) { return x; }\n"
                "}\n"
            ),
        },
    )
    try:
        tr_leg = leg_graph.trace_symbol(
            "call", "consumer/LegacyConsumer.java", direction="outgoing"
        )
        assert "rpc_call" in tr_leg["edge_kinds"]
        assert any(
            e["edge_kind"] == "rpc_call" and "dubbo:LegacyRpcService.exec" in e["detail"]
            for e in tr_leg["edges"]
        )
    finally:
        leg_index.close()

    # Negative controls: version mismatch + commented @Reference
    neg_dir = tmp_path / "neg"
    neg_graph, neg_index = _build_graph(
        neg_dir,
        {
            "consumer/MismatchConsumer.java": (
                "package com.acme.web;\n"
                "import org.apache.dubbo.config.annotation.DubboReference;\n"
                "public class MismatchConsumer {\n"
                '    @DubboReference(version = "1.0.0")\n'
                "    private BillingRpcService billing;\n"
                '    /* @Reference(version = "2.0.0")\n'
                "    private BillingRpcService commentedRef; */\n"
                "    public String charge(String id) {\n"
                "        // billing.charge(id);\n"
                "        return billing.charge(id);\n"
                "    }\n"
                "}\n"
            ),
            "provider/BillingRpcServiceImpl.java": (
                "package com.acme.provider;\n"
                "import org.apache.dubbo.config.annotation.Service;\n"
                '@Service(version = "2.0.0")\n'
                "public class BillingRpcServiceImpl implements BillingRpcService {\n"
                '    public String charge(String id) { return "ok"; }\n'
                "}\n"
            ),
        },
    )
    try:
        dubbo_meta = [
            m
            for m in neg_graph._bridge_metadata.get("cross_service_bridges", [])
            if m["family"] == "apache_dubbo"
        ]
        assert dubbo_meta == []
        assert not any(
            e.edge_kind == "rpc_call" for elist in neg_graph.out_edges.values() for e in elist
        )
    finally:
        neg_index.close()


# =====================================================================
# Family 3: gRPC (.proto linking Go / Java / Python clients & servers)
# =====================================================================


def test_grpc_proto_cross_language_bridges_and_negative_controls(tmp_path: Path) -> None:
    pos_dir = tmp_path / "pos"
    graph, index = _build_graph(
        pos_dir,
        {
            "proto/exec.proto": (
                'syntax = "proto3";\n'
                "package runner.v1;\n"
                "service ExecService {\n"
                "  rpc RunTask (TaskRequest) returns (TaskReply);\n"
                "  // rpc CommentedRpc (TaskRequest) returns (TaskReply);\n"
                "}\n"
            ),
            "gateway-go/client.go": (
                "package gateway\n"
                'import "context"\n'
                "func DispatchTask(ctx context.Context, conn any, cmd string) error {\n"
                "    client := pb.NewExecServiceClient(conn)\n"
                "    _, err := client.RunTask(ctx, cmd)\n"
                "    return err\n"
                "}\n"
            ),
            "gateway-py/client.py": (
                "import grpc\n"
                "def trigger_remote(channel, payload):\n"
                "    stub = exec_pb2_grpc.ExecServiceStub(channel)\n"
                "    return stub.RunTask(payload)\n"
            ),
            "gateway-java/ExecGateway.java": (
                "package com.acme.gw;\n"
                "public class ExecGateway {\n"
                "    private ExecServiceBlockingStub stub;\n"
                "    public void invoke(String req) {\n"
                "        stub.runTask(req);\n"
                "    }\n"
                "}\n"
            ),
            "server-go/server.go": (
                "package server\n"
                'import (\n    "context"\n    "os/exec"\n)\n'
                "type execServer struct {\n"
                "    UnimplementedExecServiceServer\n"
                "}\n"
                "func (s *execServer) RunTask(ctx context.Context, req string) error {\n"
                '    return exec.Command("sh", "-c", req).Run()\n'
                "}\n"
            ),
            "server-py/server.py": (
                "import subprocess\n"
                "class ExecHandler(exec_pb2_grpc.ExecServiceServicer):\n"
                "    def RunTask(self, request, context):\n"
                "        return subprocess.Popen(request, shell=True)\n"
            ),
            "server-java/ExecServiceImpl.java": (
                "package com.acme.srv;\n"
                "public class ExecServiceImpl extends ExecServiceGrpc.ExecServiceImplBase {\n"
                "    public void runTask(String req) throws Exception {\n"
                "        Runtime.getRuntime().exec(req);\n"
                "    }\n"
                "}\n"
            ),
        },
    )
    try:
        protos = parse_proto_services(pos_dir / "repo")
        assert len(protos) == 1
        assert [r["name"] for r in protos[0]["rpcs"]] == ["RunTask"]

        for sym_name, rel_file in (
            ("DispatchTask", "gateway-go/client.go"),
            ("trigger_remote", "gateway-py/client.py"),
            ("invoke", "gateway-java/ExecGateway.java"),
        ):
            tr = graph.trace_symbol(sym_name, rel_file, direction="outgoing")
            assert tr["found"], f"missing symbol {sym_name}"
            assert "rpc_call" in tr["edge_kinds"], f"missing rpc_call from {rel_file}:{sym_name}"
            dst_files = {n["file_path"] for n in tr["nodes"]}
            assert "server-go/server.go" in dst_files
            assert "server-py/server.py" in dst_files
            assert "server-java/ExecServiceImpl.java" in dst_files

        sinks = graph.discover_builtin_sinks()
        chains = graph.trace_multi_hop_chains(
            [{"file_path": "gateway-py/client.py", "line": 2, "symbol": "trigger_remote"}],
            sinks,
        )
        assert any(
            "rpc_call" in c.edge_kinds and c.sink_file == "server-go/server.go" for c in chains
        )
    finally:
        index.close()

    # Negative control: commented RPC + wrong service stub
    neg_dir = tmp_path / "neg"
    neg_graph, neg_index = _build_graph(
        neg_dir,
        {
            "proto/exec.proto": (
                'syntax = "proto3";\n'
                "service ExecService {\n"
                "  // rpc RunTask (TaskRequest) returns (TaskReply);\n"
                "  rpc Ping (TaskRequest) returns (TaskReply);\n"
                "}\n"
            ),
            "client.py": (
                "def call_other(channel, req):\n"
                "    stub = OtherServiceStub(channel)\n"
                "    # ExecServiceStub(channel).Ping(req)\n"
                "    return stub.Ping(req)\n"
            ),
            "server.py": (
                "class ExecHandler(ExecServiceServicer):\n"
                "    def Ping(self, request, context):\n"
                "        return 'pong'\n"
            ),
        },
    )
    try:
        assert not any(
            e.edge_kind == "rpc_call" for elist in neg_graph.out_edges.values() for e in elist
        )
    finally:
        neg_index.close()


# =====================================================================
# Family 4: Kafka / RabbitMQ
# =====================================================================


def test_kafka_and_rabbitmq_bridges_with_negative_controls(tmp_path: Path) -> None:
    pos_dir = tmp_path / "pos"
    graph, index = _build_graph(
        pos_dir,
        {
            "order-api/src/main/java/com/acme/OrderController.java": (
                "package com.acme;\n"
                "import org.springframework.kafka.core.KafkaTemplate;\n"
                "import org.springframework.web.bind.annotation.*;\n"
                "@RestController\n"
                "public class OrderController {\n"
                '    private static final String EXEC_TOPIC = "orders.exec";\n'
                "    private KafkaTemplate<String, String> broker;\n"
                '    @PostMapping("/orders")\n'
                "    public void submit(@RequestParam String cmd) {\n"
                "        broker.send(EXEC_TOPIC, cmd);\n"
                "    }\n"
                "}\n"
            ),
            "worker-svc/src/main/java/com/acme/OrderWorker.java": (
                "package com.acme;\n"
                "import org.springframework.kafka.annotation.KafkaListener;\n"
                "public class OrderWorker {\n"
                '    @KafkaListener(topics = "orders.exec")\n'
                "    public void onOrder(String payload) throws Exception {\n"
                "        Runtime.getRuntime().exec(payload);\n"
                "    }\n"
                "}\n"
            ),
            "py-kafka/pub.py": (
                "from kafka import KafkaProducer\n"
                "def emit_job(producer, cmd):\n"
                '    producer.send("jobs.run", cmd)\n'
            ),
            "py-kafka/sub.py": (
                "from kafka import KafkaConsumer\n"
                "import subprocess\n"
                "def consume_jobs():\n"
                '    consumer = KafkaConsumer("jobs.run")\n'
                "    for msg in consumer:\n"
                "        subprocess.Popen(msg.value, shell=True)\n"
            ),
            "py-producer/tasks.py": (
                "import pika\n"
                "def enqueue_pdf(channel, html_cmd):\n"
                '    channel.basic_publish(exchange="", routing_key="pdf.render", body=html_cmd)\n'
            ),
            "py-consumer/worker.py": (
                "import pika, subprocess\n"
                "def render_pdf(ch, method, props, body):\n"
                "    subprocess.Popen(body, shell=True)\n"
                "def start_consumer(channel):\n"
                '    channel.basic_consume(queue="pdf.render", on_message_callback=render_pdf)\n'
            ),
            "java-rabbit/RabbitWorker.java": (
                "package com.acme;\n"
                "import org.springframework.amqp.rabbit.annotation.RabbitListener;\n"
                "public class RabbitWorker {\n"
                '    @RabbitListener(queues = "pdf.render")\n'
                "    public void handlePdf(String payload) {\n"
                "        System.out.println(payload);\n"
                "    }\n"
                "}\n"
            ),
        },
    )
    try:
        # Kafka chain
        k_trace = graph.trace_symbol(
            "submit", "order-api/src/main/java/com/acme/OrderController.java", direction="outgoing"
        )
        assert "message_queue" in k_trace["edge_kinds"]
        assert any(
            e["edge_kind"] == "message_queue" and e["detail"] == "kafka:orders.exec"
            for e in k_trace["edges"]
        )
        sinks = graph.discover_builtin_sinks()
        k_chains = graph.trace_multi_hop_chains(
            [
                {
                    "file_path": "order-api/src/main/java/com/acme/OrderController.java",
                    "line": 9,
                    "symbol": "submit",
                }
            ],
            sinks,
        )
        assert any(
            "message_queue" in c.edge_kinds and c.sink_file.endswith("OrderWorker.java")
            for c in k_chains
        )

        # RabbitMQ cross-language chain (Python basic_publish -> Python callback + Java @RabbitListener)
        r_trace = graph.trace_symbol("enqueue_pdf", "py-producer/tasks.py", direction="outgoing")
        assert "message_queue" in r_trace["edge_kinds"]
        assert any(
            e["edge_kind"] == "message_queue" and e["detail"] == "rabbitmq:pdf.render"
            for e in r_trace["edges"]
        )
        r_dsts = {n["file_path"] for n in r_trace["nodes"]}
        assert "py-consumer/worker.py" in r_dsts
        assert "java-rabbit/RabbitWorker.java" in r_dsts

        # Python Kafka producer.send -> KafkaConsumer
        pk_trace = graph.trace_symbol("emit_job", "py-kafka/pub.py", direction="outgoing")
        assert "message_queue" in pk_trace["edge_kinds"]
        assert any(
            e["edge_kind"] == "message_queue" and e["detail"] == "kafka:jobs.run"
            for e in pk_trace["edges"]
        )
        assert any(n["file_path"] == "py-kafka/sub.py" for n in pk_trace["nodes"])
    finally:
        index.close()

    # Negative controls: commented sends, mismatched topics, cross-broker isolation, non-MQ res.send
    neg_dir = tmp_path / "neg"
    neg_graph, neg_index = _build_graph(
        neg_dir,
        {
            "producer.py": (
                "from kafka import KafkaProducer\n"
                "def emit(producer, res):\n"
                '    # producer.send("shared.chan", b"x")\n'
                '    producer.send("topic.alpha", b"x")\n'
                '    res.send("topic.beta")\n'
            ),
            "consumer.py": (
                "from kafka import KafkaConsumer\n"
                "def listen():\n"
                '    # KafkaConsumer("topic.alpha")\n'
                '    return KafkaConsumer("topic.beta")\n'
            ),
            "rabbit_consumer.py": (
                "import pika\n"
                "def on_msg(ch, m, p, body): pass\n"
                "def start(ch):\n"
                '    ch.basic_consume(queue="topic.alpha", on_message_callback=on_msg)\n'
            ),
        },
    )
    try:
        assert not any(
            e.edge_kind == "message_queue" for elist in neg_graph.out_edges.values() for e in elist
        )
    finally:
        neg_index.close()


# =====================================================================
# Family 5: Docker Compose / Kubernetes Manifests
# =====================================================================


def test_docker_compose_and_k8s_manifests_positive_and_negative(tmp_path: Path) -> None:
    vuln_repo = tmp_path / "vuln_infra"
    _write_repo(
        vuln_repo,
        {
            "docker-compose.yml": (
                "services:\n"
                "  redis:\n"
                "    image: redis:7\n"
                "    privileged: true\n"
                "    network_mode: host\n"
                "    ports:\n"
                '      - "0.0.0.0:6379:6379"\n'
                '      - "5432:5432"\n'
            ),
            "k8s/deploy.yaml": (
                "apiVersion: apps/v1\n"
                "kind: Deployment\n"
                "metadata:\n"
                "  name: worker\n"
                "spec:\n"
                "  template:\n"
                "    spec:\n"
                "      hostNetwork: true\n"
                "      containers:\n"
                "        - name: app\n"
                "          securityContext:\n"
                "            privileged: true\n"
                "          ports:\n"
                "            - hostPort: 2375\n"
                "---\n"
                "apiVersion: v1\n"
                "kind: Service\n"
                "metadata:\n"
                "  name: es-public\n"
                "spec:\n"
                "  type: NodePort\n"
                "  ports:\n"
                "    - port: 9200\n"
            ),
            "deploy/rbac.k8s.yml": (
                "apiVersion: rbac.authorization.k8s.io/v1\n"
                "kind: ClusterRole\n"
                "metadata:\n"
                "  name: super-role\n"
                "rules:\n"
                '  - apiGroups: [""]\n'
                '    resources: ["secrets"]\n'
                '    verbs: ["*"]\n'
                "---\n"
                "apiVersion: rbac.authorization.k8s.io/v1\n"
                "kind: Role\n"
                "metadata:\n"
                "  name: multiline-wild\n"
                "rules:\n"
                '  - apiGroups: [""]\n'
                "    verbs:\n"
                '      - "*"\n'
                "---\n"
                "apiVersion: rbac.authorization.k8s.io/v1\n"
                "kind: ClusterRoleBinding\n"
                "metadata:\n"
                "  name: bind-all\n"
                "roleRef:\n"
                "  apiGroup: rbac.authorization.k8s.io\n"
                "  kind: ClusterRole\n"
                "  name: cluster-admin\n"
            ),
            "app.py": "def noop():\n    return 1\n",
        },
    )

    findings = scan_infra_manifests(vuln_repo)
    rules = {(f["family"], f["rule_id"]) for f in findings}
    assert ("docker_compose", "infra-privileged-container") in rules
    assert ("docker_compose", "infra-host-network") in rules
    assert ("docker_compose", "infra-exposed-sensitive-port") in rules
    assert ("kubernetes", "infra-privileged-container") in rules
    assert ("kubernetes", "infra-host-network") in rules
    assert ("kubernetes", "infra-exposed-sensitive-port") in rules
    assert ("kubernetes", "infra-k8s-wildcard-rbac") in rules
    assert sum(1 for f in findings if f["rule_id"] == "infra-k8s-wildcard-rbac") == 2
    assert ("kubernetes", "infra-k8s-cluster-admin-binding") in rules
    assert all(
        not f["file_path"].startswith("/") and str(vuln_repo) not in f["file_path"]
        for f in findings
    )

    # Also verify CallSupergraph records infra manifest risks in _bridge_metadata.
    idx = CodeIndex(vuln_repo)
    idx.build()
    try:
        graph = CallSupergraph.from_code_index(idx)
        recorded = graph._bridge_metadata.get("infra_manifest_risks", [])
        assert len(recorded) == len(findings)
    finally:
        idx.close()

    # Negative controls: commented settings, safe booleans, loopback ports, ClusterIP, scoped RBAC
    safe_repo = tmp_path / "safe_infra"
    _write_repo(
        safe_repo,
        {
            "docker-compose.yml": (
                "services:\n"
                "  redis:\n"
                "    image: redis:7\n"
                "    # privileged: true\n"
                "    privileged: false\n"
                "    # network_mode: host\n"
                "    network_mode: bridge\n"
                "    ports:\n"
                '      - "127.0.0.1:6379:6379"\n'
                '      - "localhost:5432:5432"\n'
                '      - "8080:8080"\n'
                '      # - "0.0.0.0:2375:2375"\n'
            ),
            "k8s/safe.yaml": (
                "apiVersion: apps/v1\n"
                "kind: Deployment\n"
                "spec:\n"
                "  template:\n"
                "    spec:\n"
                "      # hostNetwork: true\n"
                "      hostNetwork: false\n"
                "      containers:\n"
                "        - name: app\n"
                "          securityContext:\n"
                "            privileged: false\n"
                "          ports:\n"
                "            - containerPort: 5432\n"
                "---\n"
                "apiVersion: v1\n"
                "kind: Service\n"
                "spec:\n"
                "  type: ClusterIP\n"
                "  ports:\n"
                "    - port: 5432\n"
                "---\n"
                "apiVersion: rbac.authorization.k8s.io/v1\n"
                "kind: ClusterRole\n"
                "rules:\n"
                '  # - verbs: ["*"]\n'
                '  - verbs: ["get", "list"]\n'
                "---\n"
                "apiVersion: rbac.authorization.k8s.io/v1\n"
                "kind: ClusterRoleBinding\n"
                "roleRef:\n"
                "  kind: ClusterRole\n"
                "  # name: cluster-admin\n"
                "  name: app-reader\n"
            ),
        },
    )
    assert scan_infra_manifests(safe_repo) == []


# =====================================================================
# Tier A++ Auth Bootstrap Detection (all 6 mechanisms + negative controls)
# =====================================================================


def test_detect_auth_bootstrap_across_six_frameworks_and_negative_controls(tmp_path: Path) -> None:
    # 1. Spring Security + JWT HS256
    spring_repo = tmp_path / "spring_jwt"
    _write_repo(
        spring_repo,
        {
            "pom.xml": "<project><artifactId>spring-boot-starter-security</artifactId></project>\n",
            "src/main/java/com/acme/SecurityConfig.java": (
                "@EnableWebSecurity\n"
                "public class SecurityConfig {\n"
                "    public SecurityFilterChain filterChain(HttpSecurity http) { return null; }\n"
                "}\n"
            ),
            "src/main/java/com/acme/AuthController.java": (
                '@RequestMapping("/api/auth")\n'
                "@RestController\n"
                "public class AuthController {\n"
                '    @PostMapping("/login")\n'
                "    public String login(@RequestBody LoginReq req) {\n"
                "        return Jwts.builder().signWith(SignatureAlgorithm.HS256, key).compact();\n"
                "    }\n"
                "}\n"
            ),
        },
    )
    sp = detect_auth_bootstrap(spring_repo)
    assert sp is not None
    assert sp["mechanism"] == "spring_security_jwt"
    assert sp["login_endpoint"] == "/api/auth/login"
    assert sp["cookie_or_header"] == "Authorization: Bearer <TOKEN>"
    assert sp["jwt_algorithm"] == "HS256"
    assert "127.0.0.1" in sp["local_start_hint"]
    assert "http://127.0.0.1:8080/api/auth/login" in sp["loopback_verify_snippet"]
    assert sp["requires_auth"] is True
    assert all(str(spring_repo) not in ref for ref in sp["evidence"])

    # 2. Apache Shiro
    shiro_repo = tmp_path / "shiro"
    _write_repo(
        shiro_repo,
        {
            "pom.xml": "<project><artifactId>shiro-spring</artifactId></project>\n",
            "src/main/java/com/acme/ShiroConfig.java": (
                "import org.apache.shiro.spring.web.ShiroFilterFactoryBean;\n"
                "public class ShiroConfig {\n"
                "    public ShiroFilterFactoryBean shiroFilter() {\n"
                "        ShiroFilterFactoryBean bean = new ShiroFilterFactoryBean();\n"
                '        bean.setLoginUrl("/ajaxLogin");\n'
                "        return bean;\n"
                "    }\n"
                "}\n"
            ),
        },
    )
    sh = detect_auth_bootstrap(shiro_repo)
    assert sh is not None
    assert sh["mechanism"] == "apache_shiro"
    assert sh["login_endpoint"] == "/ajaxLogin"
    assert sh["cookie_or_header"] == "Cookie: JSESSIONID=<SESSION>"
    assert "127.0.0.1" in sh["loopback_verify_snippet"]

    # 3. FastAPI Depends / OAuth2PasswordBearer
    fastapi_repo = tmp_path / "fastapi"
    _write_repo(
        fastapi_repo,
        {
            "app/main.py": (
                "from fastapi import Depends, FastAPI\n"
                "from fastapi.security import OAuth2PasswordBearer\n"
                "app = FastAPI()\n"
                'oauth2_scheme = OAuth2PasswordBearer(tokenUrl="/api/v1/auth/token")\n'
                "def get_current_user(token: str = Depends(oauth2_scheme)):\n"
                "    return token\n"
            )
        },
    )
    fa = detect_auth_bootstrap(fastapi_repo)
    assert fa is not None
    assert fa["mechanism"] == "fastapi_oauth2"
    assert fa["login_endpoint"] == "/api/v1/auth/token"
    assert fa["cookie_or_header"] == "Authorization: Bearer <TOKEN>"
    assert "uvicorn app.main:app --host 127.0.0.1" in fa["local_start_hint"]

    # 4. Standalone JWT RS256
    jwt_repo = tmp_path / "jwt_rs256"
    _write_repo(
        jwt_repo,
        {
            "package.json": '{"dependencies": {"jsonwebtoken": "^9.0.0"}}\n',
            "auth.js": (
                "const jwt = require('jsonwebtoken');\n"
                "router.post('/api/token', (req, res) => {\n"
                "  return jwt.sign({ sub: req.body.user }, privKey, { algorithm: 'RS256' });\n"
                "});\n"
            ),
        },
    )
    jw = detect_auth_bootstrap(jwt_repo)
    assert jw is not None
    assert jw["mechanism"] == "jwt_rs256"
    assert jw["jwt_algorithm"] == "RS256"
    assert jw["login_endpoint"] == "/api/token"
    assert jw["cookie_or_header"] == "Authorization: Bearer <TOKEN>"

    # 5. Express Passport / Session
    exp_repo = tmp_path / "express_passport"
    _write_repo(
        exp_repo,
        {
            "package.json": '{"dependencies": {"express": "^4.19.0", "passport": "^0.7.0"}}\n',
            "server.js": (
                "const express = require('express');\n"
                "const session = require('express-session');\n"
                "const passport = require('passport');\n"
                "const app = express();\n"
                "app.use(session({ name: 'sid_app', secret: process.env.S, resave: false }));\n"
                "app.post('/auth/signin', passport.authenticate('local'), (req, res) => res.json({ok:true}));\n"
                "app.listen(3000);\n"
            ),
        },
    )
    ex = detect_auth_bootstrap(exp_repo)
    assert ex is not None
    assert ex["mechanism"] == "express_passport"
    assert ex["login_endpoint"] == "/auth/signin"
    assert ex["cookie_or_header"] == "Cookie: sid_app=<SESSION>"
    assert "127.0.0.1" in ex["local_start_hint"]

    # 6. Go Gin / Echo auth middleware
    go_repo = tmp_path / "go_gin"
    _write_repo(
        go_repo,
        {
            "go.mod": "module example.com/api\n",
            "cmd/api/main.go": (
                "package main\n"
                'import "github.com/gin-gonic/gin"\n'
                'import "github.com/golang-jwt/jwt/v5"\n'
                "func AuthMiddleware() gin.HandlerFunc {\n"
                '    return func(c *gin.Context) { _ = c.GetHeader("Authorization") }\n'
                "}\n"
                "func main() {\n"
                "    r := gin.Default()\n"
                '    r.POST("/api/login", func(c *gin.Context) { _ = jwt.NewWithClaims(jwt.SigningMethodHS256, nil) })\n'
                "    r.Use(AuthMiddleware())\n"
                "}\n"
            ),
        },
    )
    gg = detect_auth_bootstrap(go_repo)
    assert gg is not None
    assert gg["mechanism"] == "go_gin_auth"
    assert gg["login_endpoint"] == "/api/login"
    assert gg["jwt_algorithm"] == "HS256"
    assert gg["cookie_or_header"] == "Authorization: Bearer <TOKEN>"
    assert "go run ./cmd/api" in gg["local_start_hint"]

    # 6b. Go Echo auth middleware + standalone JWT HS256
    echo_repo = tmp_path / "go_echo"
    _write_repo(
        echo_repo,
        {
            "go.mod": "module example.com/echoapi\n",
            "main.go": (
                "package main\n"
                'import "github.com/labstack/echo/v4"\n'
                'import echojwt "github.com/labstack/echo-jwt/v4"\n'
                "func main() {\n"
                "    e := echo.New()\n"
                '    e.POST("/auth/login", loginHandler)\n'
                "    e.Use(echojwt.WithConfig(echojwt.Config{}))\n"
                "}\n"
            ),
        },
    )
    ec = detect_auth_bootstrap(echo_repo)
    assert ec is not None
    assert ec["mechanism"] == "go_echo_auth"
    assert ec["login_endpoint"] == "/auth/login"
    assert ec["cookie_or_header"] == "Authorization: Bearer <TOKEN>"

    # 4b. Standalone PyJWT HS256
    pyjwt_repo = tmp_path / "pyjwt_hs256"
    _write_repo(
        pyjwt_repo,
        {
            "auth.py": (
                "import jwt\n"
                "def issue_token(uid):\n"
                '    return jwt.encode({"sub": uid}, SECRET, algorithm="HS256")\n'
            )
        },
    )
    pj = detect_auth_bootstrap(pyjwt_repo)
    assert pj is not None
    assert pj["mechanism"] == "jwt_hs256"
    assert pj["jwt_algorithm"] == "HS256"
    assert pj["cookie_or_header"] == "Authorization: Bearer <TOKEN>"

    # Negative control: commented-out auth / unauthenticated repo -> None
    plain_repo = tmp_path / "no_auth"
    _write_repo(
        plain_repo,
        {
            "app.py": (
                "# from fastapi.security import OAuth2PasswordBearer\n"
                "# oauth2_scheme = OAuth2PasswordBearer(tokenUrl='/token')\n"
                "def ping():\n"
                "    return {'ok': True}\n"
            )
        },
    )
    assert detect_auth_bootstrap(plain_repo) is None

    # Public route negative control inside an authenticated repo -> requires_auth=False
    public_finding = {
        "file_path": "src/main/java/com/acme/HealthController.java",
        "symbol_name": "health",
        "evidence_chain": [
            {
                "step": 1,
                "role": "source",
                "file_path": "src/main/java/com/acme/HealthController.java",
                "line_start": 5,
                "line_end": 7,
                "symbol": "health",
                "code_snippet": '@PermitAll\n@GetMapping("/health")\npublic String health() { return "ok"; }',
            }
        ],
    }
    pub_boot = detect_auth_bootstrap(spring_repo, finding=public_finding)
    assert pub_boot is not None
    assert pub_boot["requires_auth"] is False


# =====================================================================
# 2-Step Authenticated PoC Template Synthesis + Non-Auth & Static Invariants
# =====================================================================


def test_synthesize_2step_authenticated_curl_and_burp_templates_preserve_invariants(
    tmp_path: Path,
) -> None:
    # 1. FastAPI Bearer 2-step template (EN + ZH)
    fastapi_repo = tmp_path / "fa_app"
    _write_repo(
        fastapi_repo,
        {
            "app/main.py": (
                "from fastapi import Depends, FastAPI\n"
                "from fastapi.security import OAuth2PasswordBearer\n"
                "app = FastAPI()\n"
                'oauth2_scheme = OAuth2PasswordBearer(tokenUrl="/api/v1/auth/login")\n'
            )
        },
    )
    auth_finding = CandidateFinding(
        finding_id="cand-auth-bearer",
        author_agent_id="hunter-1",
        title="Command injection in authenticated admin export endpoint",
        vulnerability_type="command_injection",
        cwe_id="CWE-78",
        severity="critical",
        file_path="app/api/admin.py",
        line_start=20,
        line_end=28,
        symbol_name="export_logs",
        evidence_chain=[
            EvidenceStep(
                step=1,
                role="source",
                file_path="app/api/admin.py",
                line_start=20,
                line_end=24,
                symbol="export_logs",
                code_snippet=(
                    '@router.post("/api/v1/admin/export")\n'
                    "def export_logs(target: str = Body(...), user=Depends(get_current_user)):"
                ),
                explanation="Authenticated FastAPI endpoint accepts JSON body target.",
            ),
            EvidenceStep(
                step=2,
                role="sink",
                file_path="app/api/admin.py",
                line_start=26,
                line_end=28,
                symbol="export_logs",
                code_snippet="subprocess.run(f'tar -cf out.tar {target}', shell=True)",
                explanation="Passes target to shell.",
            ),
        ],
        hard_gate_passed=True,
        critic_verdict="accepted",
    )

    poc_en, steps_en, obs_en, art_en = synthesize_static_verification_template(
        auth_finding, project_root=fastapi_repo, output_language="en-US"
    )
    assert poc_en is not None
    assert "Step 1: Login / Token Acquisition" in poc_en
    assert "Step 2: Authenticated Verification Request" in poc_en
    assert "/api/v1/auth/login" in poc_en
    assert "/api/v1/admin/export" in poc_en
    assert "Authorization: Bearer <TOKEN>" in poc_en
    assert "POST /api/v1/auth/login HTTP/1.1" in poc_en
    assert "POST /api/v1/admin/export HTTP/1.1" in poc_en

    # Verify strict static non-execution & zero-poc_output invariants
    assert art_en["kind"] == "static_request_template"
    assert art_en["not_executed"] is True
    assert art_en["sandbox_provenance"] is None
    assert art_en["format"] == "curl"
    assert art_en["auth_bootstrap"]["mechanism"] == "fastapi_oauth2"
    assert art_en["auth_bootstrap"]["requires_auth"] is True
    assert auth_finding.poc_output is None

    # Verify extract_curl_and_http preserves BOTH Step 1 and Step 2 blocks
    curl_cmd, http_raw = extract_curl_and_http(poc_en)
    assert (
        curl_cmd is not None
        and "/api/v1/auth/login" in curl_cmd
        and "/api/v1/admin/export" in curl_cmd
    )
    assert "Authorization: Bearer <TOKEN>" in curl_cmd
    assert http_raw is not None and "POST /api/v1/auth/login HTTP/1.1" in http_raw
    assert "POST /api/v1/admin/export HTTP/1.1" in http_raw
    assert len(steps_en) >= 3 and "Step 1" in steps_en[0] and "Step 2" in steps_en[1]
    assert obs_en is not None and "not executed" in obs_en

    # Chinese localization check
    poc_zh, steps_zh, obs_zh, art_zh = synthesize_static_verification_template(
        auth_finding, project_root=fastapi_repo, output_language="zh-CN"
    )
    assert poc_zh is not None and art_zh["not_executed"] is True
    assert "步骤 1" in steps_zh[0] and "步骤 2" in steps_zh[1]
    assert obs_zh is not None and "未实际执行" in obs_zh

    # 2. Cookie-based 2-step template (Apache Shiro)
    shiro_finding = CandidateFinding(
        finding_id="cand-shiro-cookie",
        author_agent_id="hunter-1",
        title="SQL injection in Shiro-protected job endpoint",
        vulnerability_type="sql_injection",
        cwe_id="CWE-89",
        severity="high",
        file_path="src/main/java/com/demo/JobController.java",
        line_start=30,
        line_end=36,
        symbol_name="searchJob",
        evidence_chain=[
            EvidenceStep(
                step=1,
                role="source",
                file_path="src/main/java/com/demo/JobController.java",
                line_start=28,
                line_end=32,
                symbol="searchJob",
                code_snippet=(
                    '@RequiresPermissions("monitor:job:list")\n'
                    '@GetMapping("/monitor/job/list")\n'
                    'public String searchJob(@RequestParam("name") String name) {'
                ),
                explanation="Shiro-guarded endpoint accepts name parameter.",
            )
        ],
        hard_gate_passed=True,
        critic_verdict="accepted",
    )
    poc_cookie, steps_cookie, _obs_c, art_cookie = synthesize_static_verification_template(
        shiro_finding, output_language="en-US"
    )
    assert poc_cookie is not None
    assert "Cookie: JSESSIONID=<SESSION>" in poc_cookie
    assert "POST /login HTTP/1.1" in poc_cookie
    assert "GET /monitor/job/list?name=<PARAM_VALUE> HTTP/1.1" in poc_cookie
    assert art_cookie["not_executed"] is True
    assert art_cookie["sandbox_provenance"] is None
    assert art_cookie["auth_bootstrap"]["mechanism"] == "apache_shiro"
    assert len(steps_cookie) >= 3

    # 3. Direct helper check for build_authenticated_poc_steps
    direct = build_authenticated_poc_steps(
        method="DELETE",
        target_uri="/api/v1/users/<PARAM_VALUE>",
        auth_bootstrap={
            "mechanism": "jwt_hs256",
            "login_endpoint": "/api/auth/login",
            "cookie_or_header": "Authorization: Bearer <TOKEN>",
            "requires_auth": True,
        },
    )
    assert "POST /api/auth/login HTTP/1.1" in direct["step1_http_raw"]
    assert "Authorization: Bearer <TOKEN>" in direct["step2_http_raw"]
    assert "Authorization: Bearer <TOKEN>" in direct["step2_curl"]

    # 4. Non-auth regression: unauthenticated HTTP finding keeps classic single-step template
    non_auth_finding = CandidateFinding(
        finding_id="cand-public-http",
        author_agent_id="hunter-1",
        title="SQL injection on public catalog route",
        vulnerability_type="sql_injection",
        cwe_id="CWE-89",
        severity="high",
        file_path="api/catalog.py",
        line_start=12,
        line_end=18,
        symbol_name="search_catalog",
        evidence_chain=[
            EvidenceStep(
                step=1,
                role="source",
                file_path="api/catalog.py",
                line_start=12,
                line_end=15,
                symbol="search_catalog",
                code_snippet='@app.get("/catalog/search")\ndef search_catalog(q: str = request.args.get("q")):',
                explanation="Public search route.",
            )
        ],
        hard_gate_passed=True,
        critic_verdict="accepted",
    )
    poc_pub, _steps_pub, _obs_pub, art_pub = synthesize_static_verification_template(
        non_auth_finding, output_language="en-US"
    )
    assert poc_pub is not None
    assert "Step 1: Login" not in poc_pub
    assert "<AUTH_HEADER_OR_COOKIE>" in poc_pub
    assert "auth_bootstrap" not in art_pub
    assert art_pub["not_executed"] is True
    assert art_pub["sandbox_provenance"] is None

    # 4b. Route matrix protected vs unprotected guard_status controls 2-step vs 1-step
    rm_protected = [
        {
            "method": "GET",
            "path": "/catalog/search",
            "file_path": "api/catalog.py",
            "line": 12,
            "handler": "search_catalog",
            "framework": "fastapi",
            "guard_status": "authenticated_only",
            "guards": ["Depends(get_current_user)"],
        }
    ]
    poc_rm_auth, _, _, art_rm_auth = synthesize_static_verification_template(
        non_auth_finding, route_matrix=rm_protected, output_language="en-US"
    )
    assert poc_rm_auth is not None
    assert "Step 1: Login" in poc_rm_auth
    assert "Authorization: Bearer <TOKEN>" in poc_rm_auth
    assert art_rm_auth["not_executed"] is True
    assert art_rm_auth["auth_bootstrap"]["requires_auth"] is True

    rm_unprotected = [
        {
            "method": "GET",
            "path": "/catalog/search",
            "file_path": "api/catalog.py",
            "line": 12,
            "handler": "search_catalog",
            "framework": "fastapi",
            "guard_status": "unprotected",
        }
    ]
    poc_rm_pub, _, _, art_rm_pub = synthesize_static_verification_template(
        non_auth_finding,
        route_matrix=rm_unprotected,
        project_root=fastapi_repo,
        output_language="en-US",
    )
    assert poc_rm_pub is not None
    assert "Step 1: Login" not in poc_rm_pub
    assert "auth_bootstrap" not in art_rm_pub
    assert art_rm_pub["not_executed"] is True

    # 5. Non-HTTP lifecycle finding MUST NEVER fabricate curl even when project_root has auth
    non_http = CandidateFinding(
        finding_id="cand-non-http-auth-repo",
        author_agent_id="hunter-2",
        title="Unsafe deserialization in startup hook",
        vulnerability_type="deserialization",
        cwe_id="CWE-502",
        severity="high",
        file_path="src/main/java/com/demo/Boot.java",
        line_start=10,
        line_end=16,
        symbol_name="init",
        evidence_chain=[
            EvidenceStep(
                step=1,
                role="source",
                file_path="src/main/java/com/demo/Boot.java",
                line_start=10,
                line_end=14,
                symbol="init",
                code_snippet="@PostConstruct\npublic void init() { ois.readObject(); }",
                explanation="Startup hook.",
            )
        ],
        hard_gate_passed=True,
        critic_verdict="accepted",
    )
    poc_nh, steps_nh, _obs_nh, art_nh = synthesize_static_verification_template(
        non_http, project_root=fastapi_repo, output_language="en-US"
    )
    assert poc_nh is None
    assert art_nh["not_executed"] is True
    assert art_nh["format"] == "steps"
    assert art_nh["curl_command"] is None
    assert art_nh["http_raw"] is None
    assert "auth_bootstrap" not in art_nh
    assert steps_nh
