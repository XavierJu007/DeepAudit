"""Kafka and RabbitMQ producer-to-consumer cross-service bridges."""

from __future__ import annotations

import re
from collections import defaultdict
from typing import Any

from . import _csb_attr
from .constants import (
    _GO_CONST_STR_RE,
    _JAVA_CONST_STR_RE,
    _JS_CONST_STR_RE,
    _KAFKA_LISTENER_RE,
    _NON_MQ_SEND_RECEIVERS,
    _PY_CONST_STR_RE,
    _RABBIT_LISTENER_RE,
    MAX_EDGES_PER_FAMILY,
)
from .repo_graph import _add_edge, _record_metadata
from .text_utils import (
    _extract_attr_list,
    _extract_balanced_block,
    _header_chunk,
    _resolve_string_expr,
    _split_top_level_args,
)


def _extract_file_consts(lang: str, clean_src: str) -> dict[str, str]:
    consts: dict[str, str] = {}
    if lang in {"java", "kotlin"}:
        for name, val in _JAVA_CONST_STR_RE.findall(clean_src):
            consts[name] = val.strip()
    elif lang == "python":
        for name, val in _PY_CONST_STR_RE.findall(clean_src):
            consts[name] = val.strip()
    elif lang == "go":
        for name, val in _GO_CONST_STR_RE.findall(clean_src):
            consts[name] = val.strip()
    elif lang in {"javascript", "typescript"}:
        for name, val in _JS_CONST_STR_RE.findall(clean_src):
            consts[name] = val.strip()
    return consts


def _apply_mq_bridges(
    graph: Any,
    clean_by_file: dict[str, tuple[str, list[Any], str]],
    *,
    max_impls: int,
) -> int:
    """Link Kafka and RabbitMQ producers to matching consumer handlers by topic/queue."""
    max_edges = _csb_attr("MAX_EDGES_PER_FAMILY", MAX_EDGES_PER_FAMILY)
    extract_file_consts = _csb_attr("_extract_file_consts", _extract_file_consts)
    header_chunk = _csb_attr("_header_chunk", _header_chunk)
    extract_attr_list = _csb_attr("_extract_attr_list", _extract_attr_list)
    extract_balanced_block = _csb_attr("_extract_balanced_block", _extract_balanced_block)
    split_top_level_args = _csb_attr("_split_top_level_args", _split_top_level_args)
    resolve_string_expr = _csb_attr("_resolve_string_expr", _resolve_string_expr)
    add_edge = _csb_attr("_add_edge", _add_edge)
    record_metadata = _csb_attr("_record_metadata", _record_metadata)

    kafka_producers: dict[str, list[tuple[str, str, int]]] = defaultdict(list)
    kafka_consumers: dict[str, list[tuple[str, str, int]]] = defaultdict(list)
    rabbit_producers: dict[str, list[tuple[str, str, int]]] = defaultdict(list)
    rabbit_consumers: dict[str, list[tuple[str, str, int]]] = defaultdict(list)

    for rel, (lang, syms, clean_src) in clean_by_file.items():
        clean_lines = clean_src.splitlines()
        consts = extract_file_consts(lang, clean_src)
        low_src = clean_src.lower()
        has_kafka_hint = "kafka" in low_src or "producerrecord" in low_src or "sarama" in low_src
        has_rabbit_hint = (
            "rabbit" in low_src
            or "amqp" in low_src
            or "pika" in low_src
            or "basic_publish" in low_src
            or "basic_consume" in low_src
            or "basicpublish" in low_src
        )

        # Collect declared KafkaTemplate / RabbitTemplate / AmqpTemplate variable names in file.
        kafka_vars: set[str] = set()
        rabbit_vars: set[str] = set()
        if lang in {"java", "kotlin"}:
            for vm in re.finditer(
                r"\b(?:KafkaTemplate|KafkaProducer|StreamBridge)(?:<[^>]*>)?\s+([A-Za-z_]\w*)\b",
                clean_src,
            ):
                kafka_vars.add(vm.group(1))
            for vm in re.finditer(
                r"\b(?:RabbitTemplate|AmqpTemplate)(?:<[^>]*>)?\s+([A-Za-z_]\w*)\b",
                clean_src,
            ):
                rabbit_vars.add(vm.group(1))

        # Pass A: Annotation-based consumers (Java/Kotlin @KafkaListener / @RabbitListener)
        if lang in {"java", "kotlin"}:
            for sym in syms:
                if sym.kind not in {"method", "function"} or sym.is_declaration:
                    continue
                hdr = header_chunk(clean_lines, sym.line_start, sym.line_end)
                for km in _KAFKA_LISTENER_RE.finditer(hdr):
                    for topic in extract_attr_list(
                        km.group("args"), "topics", "value", consts=consts
                    ):
                        kafka_consumers[topic].append((sym.symbol_id, rel, sym.line_start))
                for rm in _RABBIT_LISTENER_RE.finditer(hdr):
                    rargs = rm.group("args") or ""
                    queues = extract_attr_list(rargs, "queues", "value", consts=consts)
                    for qm in re.finditer(r"@Queue\s*\(([^)]*)\)", rargs):
                        for q in extract_attr_list(qm.group(1), "value", "name", consts=consts):
                            if q not in queues:
                                queues.append(q)
                    for key_val in extract_attr_list(rargs, "key", consts=consts):
                        if key_val not in queues:
                            queues.append(key_val)
                    for q in queues:
                        rabbit_consumers[q].append((sym.symbol_id, rel, sym.line_start))

        # Pass B: Function/method bodies for producers and programmatic consumers.
        for sym in syms:
            if sym.kind not in {"function", "method", "route"} or sym.is_declaration:
                continue
            body = "\n".join(
                clean_lines[max(0, sym.line_start - 1) : min(len(clean_lines), sym.line_end)]
            )
            if not body.strip():
                continue

            # --- Kafka producers ---
            if lang in {"java", "kotlin"}:
                for m in re.finditer(
                    r"\b([A-Za-z_]\w*)\s*\.\s*send\s*\(",
                    body,
                ):
                    recv = m.group(1)
                    if recv not in kafka_vars and not re.search(r"kafka|streambridge", recv, re.I):
                        continue
                    args_txt, _ = extract_balanced_block(body, m.end() - 1, "(", ")")
                    args = split_top_level_args(args_txt)
                    if args:
                        topic = resolve_string_expr(args[0], consts)
                        if topic:
                            ln = sym.line_start + body.count("\n", 0, m.start())
                            kafka_producers[topic].append((sym.symbol_id, rel, ln))
                for m in re.finditer(r"\bnew\s+ProducerRecord(?:<[^>]*>)?\s*\(", body):
                    args_txt, _ = extract_balanced_block(body, m.end() - 1, "(", ")")
                    args = split_top_level_args(args_txt)
                    if args:
                        topic = resolve_string_expr(args[0], consts)
                        if topic:
                            ln = sym.line_start + body.count("\n", 0, m.start())
                            kafka_producers[topic].append((sym.symbol_id, rel, ln))

            elif lang == "python":
                for m in re.finditer(
                    r"\b(?:self\.)?([A-Za-z_]\w*)\s*\.\s*(send|produce)\s*\(",
                    body,
                ):
                    recv = m.group(1)
                    meth = m.group(2)
                    low_recv = recv.lower()
                    if low_recv in _NON_MQ_SEND_RECEIVERS:
                        continue
                    is_kafka_recv = (
                        "kafka" in low_recv
                        or (
                            "producer" in low_recv
                            and (has_kafka_hint or meth in {"send", "produce"})
                        )
                        or (meth == "produce" and has_kafka_hint)
                    )
                    if not is_kafka_recv:
                        continue
                    args_txt, _ = extract_balanced_block(body, m.end() - 1, "(", ")")
                    args = split_top_level_args(args_txt)
                    if args:
                        topic_expr = args[0]
                        if "=" in topic_expr:
                            kw_m = re.match(r"topic\s*=\s*(.+)$", topic_expr.strip())
                            topic_expr = kw_m.group(1) if kw_m else ""
                        topic = resolve_string_expr(topic_expr, consts)
                        if topic:
                            ln = sym.line_start + body.count("\n", 0, m.start())
                            kafka_producers[topic].append((sym.symbol_id, rel, ln))
                # Python Kafka consumers
                if has_kafka_hint:
                    for m in re.finditer(r"\b(?:AIO)?KafkaConsumer\s*\(", body):
                        args_txt, _ = extract_balanced_block(body, m.end() - 1, "(", ")")
                        args = split_top_level_args(args_txt)
                        if args and "=" not in args[0]:
                            topic = resolve_string_expr(args[0], consts)
                            if topic:
                                ln = sym.line_start + body.count("\n", 0, m.start())
                                kafka_consumers[topic].append((sym.symbol_id, rel, ln))
                    for m in re.finditer(r"\b[A-Za-z_]\w*\.subscribe\s*\(", body):
                        args_txt, _ = extract_balanced_block(body, m.end() - 1, "(", ")")
                        for topic in extract_attr_list(args_txt, "topics", consts=consts):
                            ln = sym.line_start + body.count("\n", 0, m.start())
                            kafka_consumers[topic].append((sym.symbol_id, rel, ln))

            elif lang == "go" and has_kafka_hint:
                for m in re.finditer(
                    r"""\b(?:kafka\.Message|sarama\.ProducerMessage)\s*\{[^}]*\bTopic\s*:\s*([^,\n}]+)""",
                    body,
                    re.S,
                ):
                    topic = resolve_string_expr(m.group(1), consts)
                    if topic:
                        ln = sym.line_start + body.count("\n", 0, m.start())
                        kafka_producers[topic].append((sym.symbol_id, rel, ln))
                for m in re.finditer(
                    r"""\bkafka\.ReaderConfig\s*\{[^}]*\bTopic\s*:\s*([^,\n}]+)""",
                    body,
                    re.S,
                ):
                    topic = resolve_string_expr(m.group(1), consts)
                    if topic:
                        ln = sym.line_start + body.count("\n", 0, m.start())
                        kafka_consumers[topic].append((sym.symbol_id, rel, ln))

            elif lang in {"javascript", "typescript"} and has_kafka_hint:
                for m in re.finditer(r"\b[A-Za-z_$][\w$]*\.send\s*\(\s*\{([^}]+)\}", body, re.S):
                    tm = re.search(r"""\btopic\s*:\s*([^,\n}]+)""", m.group(1))
                    if tm:
                        topic = resolve_string_expr(tm.group(1), consts)
                        if topic:
                            ln = sym.line_start + body.count("\n", 0, m.start())
                            kafka_producers[topic].append((sym.symbol_id, rel, ln))
                for m in re.finditer(
                    r"\b[A-Za-z_$][\w$]*\.subscribe\s*\(\s*\{([^}]+)\}", body, re.S
                ):
                    tm = re.search(r"""\btopic\s*:\s*([^,\n}]+)""", m.group(1))
                    if tm:
                        topic = resolve_string_expr(tm.group(1), consts)
                        if topic:
                            ln = sym.line_start + body.count("\n", 0, m.start())
                            kafka_consumers[topic].append((sym.symbol_id, rel, ln))

            # --- RabbitMQ producers & consumers ---
            if lang == "python":
                for m in re.finditer(r"\bbasic_publish\s*\(", body):
                    args_txt, _ = extract_balanced_block(body, m.end() - 1, "(", ")")
                    args = split_top_level_args(args_txt)
                    rk = ""
                    for arg in args:
                        rk_m = re.match(r"routing_key\s*=\s*(.+)$", arg.strip())
                        if rk_m:
                            rk = resolve_string_expr(rk_m.group(1), consts)
                            break
                    if not rk and len(args) >= 2 and "=" not in args[1]:
                        rk = resolve_string_expr(args[1], consts)
                    if rk:
                        ln = sym.line_start + body.count("\n", 0, m.start())
                        rabbit_producers[rk].append((sym.symbol_id, rel, ln))

                for m in re.finditer(r"\bbasic_consume\s*\(", body):
                    args_txt, _ = extract_balanced_block(body, m.end() - 1, "(", ")")
                    args = split_top_level_args(args_txt)
                    q_name = ""
                    cb_name = ""
                    for idx_a, arg in enumerate(args):
                        s_arg = arg.strip()
                        if q_m := re.match(r"queue\s*=\s*(.+)$", s_arg):
                            q_name = resolve_string_expr(q_m.group(1), consts)
                        elif cb_m := re.match(
                            r"on_message_callback\s*=\s*([A-Za-z_][\w.]*)$", s_arg
                        ):
                            cb_name = cb_m.group(1).rsplit(".", 1)[-1]
                        elif idx_a == 0 and "=" not in s_arg and not q_name:
                            q_name = resolve_string_expr(s_arg, consts)
                        elif idx_a == 1 and "=" not in s_arg and not cb_name:
                            if re.match(r"^[A-Za-z_][\w.]*$", s_arg):
                                cb_name = s_arg.rsplit(".", 1)[-1]
                    if q_name:
                        ln = sym.line_start + body.count("\n", 0, m.start())
                        target_sid = None
                        if cb_name:
                            finder = getattr(graph, "_find_preferred_symbol", None)
                            if callable(finder):
                                target_sid = finder(rel, cb_name)
                        rabbit_consumers[q_name].append((target_sid or sym.symbol_id, rel, ln))

            elif lang in {"java", "kotlin"}:
                for m in re.finditer(
                    r"\b([A-Za-z_]\w*)\s*\.\s*(?:convertAndSend|send)\s*\(",
                    body,
                ):
                    recv = m.group(1)
                    if recv not in rabbit_vars and not re.search(r"rabbit|amqp", recv, re.I):
                        continue
                    args_txt, _ = extract_balanced_block(body, m.end() - 1, "(", ")")
                    args = split_top_level_args(args_txt)
                    ln = sym.line_start + body.count("\n", 0, m.start())
                    keys: list[str] = []
                    if len(args) >= 3:
                        rk = resolve_string_expr(args[1], consts)
                        if rk:
                            keys.append(rk)
                    if args:
                        first_q = resolve_string_expr(args[0], consts)
                        if first_q and first_q not in keys:
                            keys.append(first_q)
                    for qk in keys:
                        rabbit_producers[qk].append((sym.symbol_id, rel, ln))
                for m in re.finditer(r"\bbasicPublish\s*\(", body):
                    args_txt, _ = extract_balanced_block(body, m.end() - 1, "(", ")")
                    args = split_top_level_args(args_txt)
                    if len(args) >= 2:
                        rk = resolve_string_expr(args[1], consts)
                        if rk:
                            ln = sym.line_start + body.count("\n", 0, m.start())
                            rabbit_producers[rk].append((sym.symbol_id, rel, ln))

            elif lang == "go" and has_rabbit_hint:
                for m in re.finditer(r"\bPublish(?:WithContext)?\s*\(", body):
                    args_txt, _ = extract_balanced_block(body, m.end() - 1, "(", ")")
                    args = split_top_level_args(args_txt)
                    rk_idx = 2 if "WithContext" in m.group(0) else 1
                    if len(args) > rk_idx:
                        rk = resolve_string_expr(args[rk_idx], consts)
                        if rk:
                            ln = sym.line_start + body.count("\n", 0, m.start())
                            rabbit_producers[rk].append((sym.symbol_id, rel, ln))
                for m in re.finditer(r"\bConsume\s*\(", body):
                    args_txt, _ = extract_balanced_block(body, m.end() - 1, "(", ")")
                    args = split_top_level_args(args_txt)
                    if args:
                        q_name = resolve_string_expr(args[0], consts)
                        if q_name:
                            ln = sym.line_start + body.count("\n", 0, m.start())
                            rabbit_consumers[q_name].append((sym.symbol_id, rel, ln))

            elif lang in {"javascript", "typescript"} and has_rabbit_hint:
                for m in re.finditer(r"\bsendToQueue\s*\(", body):
                    args_txt, _ = extract_balanced_block(body, m.end() - 1, "(", ")")
                    args = split_top_level_args(args_txt)
                    if args:
                        q_name = resolve_string_expr(args[0], consts)
                        if q_name:
                            ln = sym.line_start + body.count("\n", 0, m.start())
                            rabbit_producers[q_name].append((sym.symbol_id, rel, ln))
                for m in re.finditer(r"\bconsume\s*\(", body):
                    args_txt, _ = extract_balanced_block(body, m.end() - 1, "(", ")")
                    args = split_top_level_args(args_txt)
                    if args:
                        q_name = resolve_string_expr(args[0], consts)
                        if q_name:
                            ln = sym.line_start + body.count("\n", 0, m.start())
                            target_sid = None
                            if len(args) >= 2 and re.match(r"^[A-Za-z_$][\w$]*$", args[1].strip()):
                                finder = getattr(graph, "_find_preferred_symbol", None)
                                if callable(finder):
                                    target_sid = finder(rel, args[1].strip())
                            rabbit_consumers[q_name].append((target_sid or sym.symbol_id, rel, ln))

    edges_added = 0

    def _wire_broker(
        broker: str,
        producers: dict[str, list[tuple[str, str, int]]],
        consumers: dict[str, list[tuple[str, str, int]]],
    ) -> None:
        nonlocal edges_added
        for channel_name in sorted(producers):
            subs = consumers.get(channel_name)
            if not subs:
                continue
            for src_id, src_file, src_line in producers[channel_name]:
                for dst_id, dst_file, _dst_line in subs[:max_impls]:
                    if src_id == dst_id or edges_added >= max_edges:
                        continue
                    if add_edge(
                        graph,
                        src_id,
                        dst_id,
                        "message_queue",
                        src_line,
                        confidence=0.88,
                        detail=f"{broker}:{channel_name}",
                    ):
                        edges_added += 1
                    record_metadata(
                        graph,
                        "cross_service_bridges",
                        {
                            "family": broker,
                            "protocol": "message_queue",
                            "channel": channel_name,
                            "src_file": src_file,
                            "src_symbol": graph.symbols[src_id].qualified_name,
                            "dst_file": dst_file,
                            "dst_symbol": graph.symbols[dst_id].qualified_name,
                            "line": src_line,
                        },
                    )

    _wire_broker("kafka", kafka_producers, kafka_consumers)
    _wire_broker("rabbitmq", rabbit_producers, rabbit_consumers)
    return edges_added
