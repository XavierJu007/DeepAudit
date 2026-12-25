"""Wave 14B tests: deep deterministic business logic detectors & slice seed builder."""

from __future__ import annotations

import json
from pathlib import Path

from app.services.audit_engine.business_logic_analyzer import (
    analyze_business_logic_anomalies,
    build_business_logic_slice_seeds,
)
from app.services.audit_engine.route_matrix import extract_route_matrix

EXPECTED_ANOMALY_KEYS = {
    "anomaly_id",
    "kind",
    "severity",
    "method",
    "path",
    "file_path",
    "line",
    "peer_protected_ratio",
    "evidence",
    "cwe_id",
}


def _write(root: Path, rel: str, content: str) -> Path:
    path = root / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")
    return path


def _assert_no_host_path(obj: object, root: Path) -> None:
    blob = json.dumps(obj, ensure_ascii=False)
    for prefix in (str(root), str(root.resolve(strict=False))):
        assert prefix not in blob, f"Host path leaked: {prefix}"


def _kinds_by_path(anomalies: list[dict], kind: str) -> set[tuple[str, str]]:
    return {(a["file_path"], a["path"]) for a in anomalies if a["kind"] == kind}


# ---------------------------------------------------------------------------
# 1. mass_assignment_candidate across Java / Python / Go / Node/TS
# ---------------------------------------------------------------------------


def test_mass_assignment_multilang_positives_and_negative_controls(tmp_path: Path):
    # Java entity with unprotected role/balance vs protected @JsonIgnore / READ_ONLY / DTO.
    _write(
        tmp_path,
        "src/main/java/com/acme/User.java",
        "\n".join(
            [
                "package com.acme;",
                "public class User {",
                "    private String name;",
                "    private String role;",
                "    private boolean isAdmin;",
                "}",
            ]
        ),
    )
    _write(
        tmp_path,
        "src/main/java/com/acme/SafeUser.java",
        "\n".join(
            [
                "package com.acme;",
                "import com.fasterxml.jackson.annotation.JsonIgnore;",
                "import com.fasterxml.jackson.annotation.JsonProperty;",
                "public class SafeUser {",
                "    private String name;",
                "    @JsonIgnore",
                "    private String role;",
                "    @JsonProperty(access = JsonProperty.Access.READ_ONLY)",
                "    private String status;",
                "}",
            ]
        ),
    )
    _write(
        tmp_path,
        "src/main/java/com/acme/UserController.java",
        "\n".join(
            [
                "package com.acme;",
                "import org.springframework.web.bind.annotation.*;",
                "@RestController",
                '@RequestMapping("/api/users")',
                "public class UserController {",
                '    @PostMapping("/vuln")',
                "    public User createVuln(@RequestBody User user) {",
                "        return userRepo.save(user);",
                "    }",
                '    @PostMapping("/safe-entity")',
                "    public SafeUser createSafeEntity(@RequestBody SafeUser user) {",
                "        return safeUserRepo.save(user);",
                "    }",
                '    @PostMapping("/safe-dto")',
                "    public User createSafeDto(@RequestBody UpdateUserDTO dto) {",
                "        return userService.createFromDto(dto);",
                "    }",
                "}",
            ]
        ),
    )
    # Python FastAPI/Django: User(**payload.dict()) vs exclude= / DTO / allowlist.
    _write(
        tmp_path,
        "app/users_py.py",
        "\n".join(
            [
                "from fastapi import APIRouter",
                "router = APIRouter()",
                "",
                "class Member:",
                "    name: str",
                "    role: str",
                "    is_admin: bool",
                "",
                "@router.post('/api/register')",
                "def register_vuln(payload):",
                "    user = Member(**payload.dict())",
                "    return repo.save(user)",
                "",
                "@router.post('/api/py/safe-exclude')",
                "def register_safe_exclude(payload):",
                "    user = Member(**payload.dict(exclude={'role', 'is_admin'}))",
                "    return repo.save(user)",
                "",
                "@router.post('/api/py/safe-setattr')",
                "def update_safe_setattr(user, payload):",
                "    ALLOWED_FIELDS = {'name', 'email'}",
                "    for k, v in payload.dict().items():",
                "        if k in ALLOWED_FIELDS:",
                "            setattr(user, k, v)",
                "    return repo.save(user)",
                "",
                "@router.post('/api/py/vuln-setattr')",
                "def update_vuln_setattr(user, payload):",
                "    for k, v in payload.dict().items():",
                "        setattr(user, k, v)",
                "    return repo.save(user)",
                "",
                "@router.post('/api/py/django-vuln')",
                "def django_create_vuln(request):",
                "    return Member.objects.create(**request.data)",
            ]
        ),
    )
    # Go Gin: ShouldBindJSON(&account) with exported Role vs json:"-" / DTO / Select.
    _write(
        tmp_path,
        "internal/account.go",
        "\n".join(
            [
                "package internal",
                "import (",
                '    "github.com/gin-gonic/gin"',
                ")",
                "type Account struct {",
                '    Name string `json:"name"`',
                '    Role string `json:"role"`',
                '    Balance int64 `json:"balance"`',
                "}",
                "type SafeAccount struct {",
                '    Name string `json:"name"`',
                '    Role string `json:"-"`',
                '    Status string `json:"-"`',
                "}",
                "func UpdateVuln(c *gin.Context) {",
                "    var acct Account",
                "    if err := c.ShouldBindJSON(&acct); err != nil { return }",
                "    db.Save(&acct)",
                "}",
                "func UpdateSafeTag(c *gin.Context) {",
                "    var acct SafeAccount",
                "    if err := c.ShouldBindJSON(&acct); err != nil { return }",
                "    db.Save(&acct)",
                "}",
                "func UpdateSafeSelect(c *gin.Context) {",
                "    var acct Account",
                "    if err := c.ShouldBindJSON(&acct); err != nil { return }",
                '    db.Select("name").Updates(&acct)',
                "}",
                "func UpdateSafeDTO(c *gin.Context) {",
                "    var req UpdateAccountRequest",
                "    if err := c.ShouldBindJSON(&req); err != nil { return }",
                "    db.Updates(&req)",
                "}",
            ]
        ),
    )
    # Node/TS Express & NestJS.
    _write(
        tmp_path,
        "web/profile.ts",
        "\n".join(
            [
                "import express from 'express';",
                "const router = express.Router();",
                "router.post('/api/ts/create-vuln', async (req, res) => {",
                "    const doc = await Account.create(req.body);",
                "    return res.json(doc);",
                "});",
                "router.patch('/api/ts/assign-vuln', async (req, res) => {",
                "    Object.assign(user, req.body);",
                "    await user.save();",
                "    return res.json(user);",
                "});",
                "router.patch('/api/ts/safe-pick', async (req, res) => {",
                "    const safe = _.pick(req.body, ['name', 'bio']);",
                "    Object.assign(user, safe);",
                "    return res.json(user);",
                "});",
                "router.patch('/api/ts/safe-destructure', async (req, res) => {",
                "    const { name, bio } = req.body;",
                "    await Account.update({ name, bio });",
                "    return res.json({ ok: true });",
                "});",
                "class ProfileController {",
                "    @Patch('/api/nest/vuln')",
                "    updateVuln(@Body() body: Partial<User>) {",
                "        return this.repo.save(body);",
                "    }",
                "    @Patch('/api/nest/safe-pick')",
                "    updateSafePick(@Body() body: Pick<User, 'name'>) {",
                "        return this.repo.save(body);",
                "    }",
                "    @Patch('/api/nest/safe-omit')",
                "    updateSafeOmit(@Body() body: Omit<User, 'role' | 'isAdmin'>) {",
                "        return this.repo.save(body);",
                "    }",
                "}",
            ]
        ),
    )

    matrix = extract_route_matrix(tmp_path)
    routes = list(matrix["routes"])
    # Add explicit Go routes in case route_matrix needs router registration lines.
    routes.extend(
        [
            {
                "method": "PUT",
                "path": "/api/go/vuln",
                "file_path": "internal/account.go",
                "line": 15,
                "handler": "UpdateVuln",
                "guard_status": "authenticated_only",
            },
            {
                "method": "PUT",
                "path": "/api/go/safe-tag",
                "file_path": "internal/account.go",
                "line": 20,
                "handler": "UpdateSafeTag",
                "guard_status": "authenticated_only",
            },
            {
                "method": "PUT",
                "path": "/api/go/safe-select",
                "file_path": "internal/account.go",
                "line": 25,
                "handler": "UpdateSafeSelect",
                "guard_status": "authenticated_only",
            },
            {
                "method": "PUT",
                "path": "/api/go/safe-dto",
                "file_path": "internal/account.go",
                "line": 30,
                "handler": "UpdateSafeDTO",
                "guard_status": "authenticated_only",
            },
            {
                "method": "PATCH",
                "path": "/api/nest/vuln",
                "file_path": "web/profile.ts",
                "line": 24,
                "handler": "updateVuln",
                "guard_status": "authenticated_only",
            },
            {
                "method": "PATCH",
                "path": "/api/nest/safe-pick",
                "file_path": "web/profile.ts",
                "line": 28,
                "handler": "updateSafePick",
                "guard_status": "authenticated_only",
            },
            {
                "method": "PATCH",
                "path": "/api/nest/safe-omit",
                "file_path": "web/profile.ts",
                "line": 32,
                "handler": "updateSafeOmit",
                "guard_status": "authenticated_only",
            },
        ]
    )

    anomalies = analyze_business_logic_anomalies(tmp_path, routes)
    _assert_no_host_path(anomalies, tmp_path)
    hits = _kinds_by_path(anomalies, "mass_assignment_candidate")

    # Positives across all 4 languages (including /api/register!).
    assert ("src/main/java/com/acme/UserController.java", "/api/users/vuln") in hits
    assert ("app/users_py.py", "/api/register") in hits
    assert ("app/users_py.py", "/api/py/vuln-setattr") in hits
    assert ("app/users_py.py", "/api/py/django-vuln") in hits
    assert ("internal/account.go", "/api/go/vuln") in hits
    assert ("web/profile.ts", "/api/ts/create-vuln") in hits
    assert ("web/profile.ts", "/api/ts/assign-vuln") in hits
    assert ("web/profile.ts", "/api/nest/vuln") in hits

    # Negative controls MUST NOT be flagged.
    assert ("src/main/java/com/acme/UserController.java", "/api/users/safe-entity") not in hits
    assert ("src/main/java/com/acme/UserController.java", "/api/users/safe-dto") not in hits
    assert ("app/users_py.py", "/api/py/safe-exclude") not in hits
    assert ("app/users_py.py", "/api/py/safe-setattr") not in hits
    assert ("internal/account.go", "/api/go/safe-tag") not in hits
    assert ("internal/account.go", "/api/go/safe-select") not in hits
    assert ("internal/account.go", "/api/go/safe-dto") not in hits
    assert ("web/profile.ts", "/api/ts/safe-pick") not in hits
    assert ("web/profile.ts", "/api/ts/safe-destructure") not in hits
    assert ("web/profile.ts", "/api/nest/safe-pick") not in hits
    assert ("web/profile.ts", "/api/nest/safe-omit") not in hits

    for a in anomalies:
        assert set(a) == EXPECTED_ANOMALY_KEYS
        if a["kind"] == "mass_assignment_candidate":
            assert a["cwe_id"] == "CWE-915"
            assert a["peer_protected_ratio"] is None


# ---------------------------------------------------------------------------
# 2. race_condition_toctou across Java / Python / Go / Node/TS
# ---------------------------------------------------------------------------


def test_race_condition_toctou_multilang_and_locking_controls(tmp_path: Path):
    _write(
        tmp_path,
        "app/wallet.py",
        "\n".join(
            [
                "def withdraw_vuln(wallet_id, amount):",
                "    wallet = db.query(Wallet).filter_by(id=wallet_id).first()",
                "    if wallet.balance < amount:",
                "        raise ValueError('insufficient')",
                "    wallet.balance -= amount",
                "    db.commit()",
                "",
                "def withdraw_safe_for_update(wallet_id, amount):",
                "    wallet = Wallet.objects.select_for_update().get(id=wallet_id)",
                "    if wallet.balance < amount:",
                "        raise ValueError('insufficient')",
                "    wallet.balance -= amount",
                "    wallet.save()",
                "",
                "def withdraw_safe_atomic(wallet_id, amount):",
                "    wallet = db.query(Wallet).filter_by(id=wallet_id).first()",
                "    if wallet.balance < amount:",
                "        raise ValueError('insufficient')",
                "    Wallet.objects.filter(id=wallet_id, balance__gte=amount).update(balance=0)",
                "",
                "def redeem_coupon_safe_redis(code):",
                "    coupon = repo.get_coupon(code)",
                "    if coupon.redeemed:",
                "        raise ValueError('used')",
                "    if not redis.set(f'lock:{code}', '1', nx=True):",
                "        raise ValueError('busy')",
                "    coupon.redeemed = True",
                "    repo.save(coupon)",
            ]
        ),
    )
    _write(
        tmp_path,
        "src/main/java/com/acme/StockService.java",
        "\n".join(
            [
                "package com.acme;",
                "import jakarta.persistence.Version;",
                "public class VersionedStock {",
                "    @Version",
                "    private Long version;",
                "    private int stock;",
                "}",
                "public class StockService {",
                "    public void reserveVuln(Long id, int qty) {",
                "        Item item = repo.findById(id).orElseThrow();",
                "        if (item.getStock() < qty) { throw new RuntimeException(); }",
                "        item.setStock(item.getStock() - qty);",
                "        repo.save(item);",
                "    }",
                "    public void reserveSafeLock(Long id, int qty) {",
                "        Item item = entityManager.find(Item.class, id, LockModeType.PESSIMISTIC_WRITE);",
                "        if (item.getStock() < qty) { throw new RuntimeException(); }",
                "        item.setStock(item.getStock() - qty);",
                "    }",
                "    public synchronized void reserveSafeSync(Long id, int qty) {",
                "        Item item = repo.findById(id).orElseThrow();",
                "        if (item.getStock() < qty) { throw new RuntimeException(); }",
                "        item.setStock(item.getStock() - qty);",
                "    }",
                "    public void reserveSafeVersion(Long id, int qty) {",
                "        VersionedStock s = versionedRepo.findById(id).orElseThrow();",
                "        if (s.getStock() < qty) { throw new RuntimeException(); }",
                "        s.setStock(s.getStock() - qty);",
                "    }",
                "}",
            ]
        ),
    )
    _write(
        tmp_path,
        "internal/points.go",
        "\n".join(
            [
                "package internal",
                "func SpendPointsVuln(id int64, cost int64) {",
                "    var acct Account",
                "    db.First(&acct, id)",
                "    if acct.Points < cost { return }",
                "    acct.Points -= cost",
                "    db.Save(&acct)",
                "}",
                "func SpendPointsSafeMutex(id int64, cost int64) {",
                "    mu.Lock()",
                "    defer mu.Unlock()",
                "    var acct Account",
                "    db.First(&acct, id)",
                "    if acct.Points < cost { return }",
                "    acct.Points -= cost",
                "    db.Save(&acct)",
                "}",
            ]
        ),
    )
    _write(
        tmp_path,
        "web/coupon.ts",
        "\n".join(
            [
                "export async function redeemVuln(req, res) {",
                "    const coupon = await Coupon.findById(req.params.id);",
                "    if (coupon.used) return res.status(409).end();",
                "    coupon.used = true;",
                "    await coupon.save();",
                "    return res.json({ ok: true });",
                "}",
                "export async function redeemSafeSql(req, res) {",
                "    const rows = await db.query('SELECT * FROM coupons WHERE id=$1 FOR UPDATE', [req.params.id]);",
                "    if (rows[0].used) return res.status(409).end();",
                "    await db.query('UPDATE coupons SET used=true WHERE id=$1', [req.params.id]);",
                "    return res.json({ ok: true });",
                "}",
            ]
        ),
    )

    routes = [
        {
            "method": "POST",
            "path": "/api/wallet/withdraw",
            "file_path": "app/wallet.py",
            "line": 1,
            "handler": "withdraw_vuln",
            "guard_status": "authenticated_only",
        },
        {
            "method": "POST",
            "path": "/api/wallet/withdraw-fu",
            "file_path": "app/wallet.py",
            "line": 8,
            "handler": "withdraw_safe_for_update",
            "guard_status": "authenticated_only",
        },
        {
            "method": "POST",
            "path": "/api/wallet/withdraw-atomic",
            "file_path": "app/wallet.py",
            "line": 15,
            "handler": "withdraw_safe_atomic",
            "guard_status": "authenticated_only",
        },
        {
            "method": "POST",
            "path": "/api/coupon/redis",
            "file_path": "app/wallet.py",
            "line": 22,
            "handler": "redeem_coupon_safe_redis",
            "guard_status": "authenticated_only",
        },
        {
            "method": "POST",
            "path": "/api/stock/vuln",
            "file_path": "src/main/java/com/acme/StockService.java",
            "line": 9,
            "handler": "reserveVuln",
            "guard_status": "authenticated_only",
        },
        {
            "method": "POST",
            "path": "/api/stock/safe-pw",
            "file_path": "src/main/java/com/acme/StockService.java",
            "line": 15,
            "handler": "reserveSafeLock",
            "guard_status": "authenticated_only",
        },
        {
            "method": "POST",
            "path": "/api/stock/safe-sync",
            "file_path": "src/main/java/com/acme/StockService.java",
            "line": 20,
            "handler": "reserveSafeSync",
            "guard_status": "authenticated_only",
        },
        {
            "method": "POST",
            "path": "/api/stock/safe-ver",
            "file_path": "src/main/java/com/acme/StockService.java",
            "line": 25,
            "handler": "reserveSafeVersion",
            "guard_status": "authenticated_only",
        },
        {
            "method": "POST",
            "path": "/api/points/vuln",
            "file_path": "internal/points.go",
            "line": 2,
            "handler": "SpendPointsVuln",
            "guard_status": "authenticated_only",
        },
        {
            "method": "POST",
            "path": "/api/points/safe",
            "file_path": "internal/points.go",
            "line": 9,
            "handler": "SpendPointsSafeMutex",
            "guard_status": "authenticated_only",
        },
        {
            "method": "POST",
            "path": "/api/coupon/vuln",
            "file_path": "web/coupon.ts",
            "line": 1,
            "handler": "redeemVuln",
            "guard_status": "authenticated_only",
        },
        {
            "method": "POST",
            "path": "/api/coupon/safe",
            "file_path": "web/coupon.ts",
            "line": 8,
            "handler": "redeemSafeSql",
            "guard_status": "authenticated_only",
        },
    ]

    anomalies = analyze_business_logic_anomalies(tmp_path, routes)
    hits = _kinds_by_path(anomalies, "race_condition_toctou")
    assert ("app/wallet.py", "/api/wallet/withdraw") in hits
    assert ("src/main/java/com/acme/StockService.java", "/api/stock/vuln") in hits
    assert ("internal/points.go", "/api/points/vuln") in hits
    assert ("web/coupon.ts", "/api/coupon/vuln") in hits

    assert ("app/wallet.py", "/api/wallet/withdraw-fu") not in hits
    assert ("app/wallet.py", "/api/wallet/withdraw-atomic") not in hits
    assert ("app/wallet.py", "/api/coupon/redis") not in hits
    assert ("src/main/java/com/acme/StockService.java", "/api/stock/safe-pw") not in hits
    assert ("src/main/java/com/acme/StockService.java", "/api/stock/safe-sync") not in hits
    assert ("src/main/java/com/acme/StockService.java", "/api/stock/safe-ver") not in hits
    assert ("internal/points.go", "/api/points/safe") not in hits
    assert ("web/coupon.ts", "/api/coupon/safe") not in hits


# ---------------------------------------------------------------------------
# 3. state_machine_skip across Java / Python / Go / Node/TS
# ---------------------------------------------------------------------------


def test_state_machine_skip_multilang_and_prior_state_guards(tmp_path: Path):
    _write(
        tmp_path,
        "app/orders_sm.py",
        "\n".join(
            [
                "def mark_paid_vuln(order_id):",
                "    order = repo.get(order_id)",
                "    order.status = 'paid'",
                "    repo.save(order)",
                "",
                "def mark_paid_safe(order_id):",
                "    order = repo.get(order_id)",
                "    if order.status != 'pending':",
                "        raise ValueError('bad state')",
                "    order.status = 'paid'",
                "    repo.save(order)",
                "",
                "def refund_sql_vuln(order_id):",
                "    db.execute(\"UPDATE orders SET status = 'refunded' WHERE id = :id\", {'id': order_id})",
                "",
                "def refund_sql_safe(order_id):",
                "    db.execute(\"UPDATE orders SET status = 'refunded' WHERE id = :id AND status = 'paid'\", {'id': order_id})",
            ]
        ),
    )
    _write(
        tmp_path,
        "src/main/java/com/acme/OrderMapper.java",
        "\n".join(
            [
                "package com.acme;",
                "public interface OrderMapper {",
                "    @Update(\"UPDATE orders SET status = 'shipped' WHERE id = #{id}\")",
                "    int shipVuln(Long id);",
                "    @Update(\"UPDATE orders SET status = 'shipped' WHERE id = #{id} AND status = 'paid'\")",
                "    int shipSafe(Long id);",
                "}",
            ]
        ),
    )
    _write(
        tmp_path,
        "internal/tx.go",
        "\n".join(
            [
                "package internal",
                "func SettleVuln(id int64) {",
                '    db.Model(&Tx{}).Where("id = ?", id).Update("status", "settled")',
                "}",
                "func SettleSafe(id int64) {",
                '    db.Model(&Tx{}).Where("id = ? AND status = ?", id, "pending").Update("status", "settled")',
                "}",
            ]
        ),
    )
    _write(
        tmp_path,
        "web/kyc.ts",
        "\n".join(
            [
                "export async function verifyVuln(req, res) {",
                "    await User.updateOne({ _id: req.params.id }, { $set: { status: 'verified' } });",
                "    return res.json({ ok: true });",
                "}",
                "export async function verifySafe(req, res) {",
                "    await User.updateOne({ _id: req.params.id, status: 'pending' }, { $set: { status: 'verified' } });",
                "    return res.json({ ok: true });",
                "}",
            ]
        ),
    )

    routes = [
        {
            "method": "POST",
            "path": "/api/orders/pay-vuln",
            "file_path": "app/orders_sm.py",
            "line": 1,
            "handler": "mark_paid_vuln",
            "guard_status": "authenticated_only",
        },
        {
            "method": "POST",
            "path": "/api/orders/pay-safe",
            "file_path": "app/orders_sm.py",
            "line": 6,
            "handler": "mark_paid_safe",
            "guard_status": "authenticated_only",
        },
        {
            "method": "POST",
            "path": "/api/orders/refund-vuln",
            "file_path": "app/orders_sm.py",
            "line": 13,
            "handler": "refund_sql_vuln",
            "guard_status": "authenticated_only",
        },
        {
            "method": "POST",
            "path": "/api/orders/refund-safe",
            "file_path": "app/orders_sm.py",
            "line": 16,
            "handler": "refund_sql_safe",
            "guard_status": "authenticated_only",
        },
        {
            "method": "POST",
            "path": "/api/orders/ship-vuln",
            "file_path": "src/main/java/com/acme/OrderMapper.java",
            "line": 3,
            "handler": "shipVuln",
            "guard_status": "authenticated_only",
        },
        {
            "method": "POST",
            "path": "/api/orders/ship-safe",
            "file_path": "src/main/java/com/acme/OrderMapper.java",
            "line": 5,
            "handler": "shipSafe",
            "guard_status": "authenticated_only",
        },
        {
            "method": "POST",
            "path": "/api/tx/settle-vuln",
            "file_path": "internal/tx.go",
            "line": 2,
            "handler": "SettleVuln",
            "guard_status": "authenticated_only",
        },
        {
            "method": "POST",
            "path": "/api/tx/settle-safe",
            "file_path": "internal/tx.go",
            "line": 5,
            "handler": "SettleSafe",
            "guard_status": "authenticated_only",
        },
        {
            "method": "POST",
            "path": "/api/kyc/verify-vuln",
            "file_path": "web/kyc.ts",
            "line": 1,
            "handler": "verifyVuln",
            "guard_status": "authenticated_only",
        },
        {
            "method": "POST",
            "path": "/api/kyc/verify-safe",
            "file_path": "web/kyc.ts",
            "line": 5,
            "handler": "verifySafe",
            "guard_status": "authenticated_only",
        },
    ]

    anomalies = analyze_business_logic_anomalies(tmp_path, routes)
    hits = _kinds_by_path(anomalies, "state_machine_skip")
    assert ("app/orders_sm.py", "/api/orders/pay-vuln") in hits
    assert ("app/orders_sm.py", "/api/orders/refund-vuln") in hits
    assert ("src/main/java/com/acme/OrderMapper.java", "/api/orders/ship-vuln") in hits
    assert ("internal/tx.go", "/api/tx/settle-vuln") in hits
    assert ("web/kyc.ts", "/api/kyc/verify-vuln") in hits

    assert ("app/orders_sm.py", "/api/orders/pay-safe") not in hits
    assert ("app/orders_sm.py", "/api/orders/refund-safe") not in hits
    assert ("src/main/java/com/acme/OrderMapper.java", "/api/orders/ship-safe") not in hits
    assert ("internal/tx.go", "/api/tx/settle-safe") not in hits
    assert ("web/kyc.ts", "/api/kyc/verify-safe") not in hits


# ---------------------------------------------------------------------------
# 4. numeric_tampering across Java / Python / Go / Node/TS
# ---------------------------------------------------------------------------


def test_numeric_tampering_multilang_and_bounds_catalog_controls(tmp_path: Path):
    _write(
        tmp_path,
        "app/checkout.py",
        "\n".join(
            [
                "from decimal import Decimal",
                "def checkout_vuln(payload):",
                "    total = payload.price * payload.qty",
                "    return payment.charge(total)",
                "",
                "def checkout_safe_catalog_and_bounds(payload):",
                "    if payload.qty <= 0:",
                "        raise ValueError('bad qty')",
                "    product = product_repo.find_by_id(payload.product_id)",
                "    total = product.price * payload.qty",
                "    return payment.charge(total)",
                "",
                "def transfer_safe_decimal(amount: Decimal):",
                "    if amount <= Decimal('0'):",
                "        raise ValueError('non-positive')",
                "    return wallet_service.transfer(amount)",
                "",
                "def transfer_vuln(amount: Decimal):",
                "    return wallet_service.transfer(amount)",
            ]
        ),
    )
    _write(
        tmp_path,
        "src/main/java/com/acme/BillingController.java",
        "\n".join(
            [
                "package com.acme;",
                "import java.math.BigDecimal;",
                "public class BillingController {",
                "    public void payVuln(@RequestParam BigDecimal amount) {",
                "        billingService.charge(amount);",
                "    }",
                "    public void paySafe(@RequestParam BigDecimal amount) {",
                "        if (amount.compareTo(BigDecimal.ZERO) <= 0) { throw new IllegalArgumentException(); }",
                "        billingService.charge(amount);",
                "    }",
                "}",
            ]
        ),
    )
    _write(
        tmp_path,
        "internal/checkout.go",
        "\n".join(
            [
                "package internal",
                "func ChargeVuln(c *gin.Context) {",
                '    amount := c.Query("amount")',
                "    charge(amount)",
                "}",
                "func ChargeSafe(c *gin.Context) {",
                "    if req.Amount <= 0 { return }",
                "    charge(req.Amount)",
                "}",
            ]
        ),
    )
    _write(
        tmp_path,
        "web/cart.ts",
        "\n".join(
            [
                "export async function checkoutVuln(req, res) {",
                "    const { price, qty } = req.body;",
                "    const total = price * qty;",
                "    await stripe.charge(total);",
                "    return res.json({ total });",
                "}",
                "export async function checkoutSafe(req, res) {",
                "    const { qty } = req.body;",
                "    if (qty <= 0) return res.status(400).end();",
                "    const product = await Product.findById(req.body.productId);",
                "    const total = product.price * qty;",
                "    await stripe.charge(total);",
                "    return res.json({ total });",
                "}",
            ]
        ),
    )

    routes = [
        {
            "method": "POST",
            "path": "/api/checkout/vuln",
            "file_path": "app/checkout.py",
            "line": 2,
            "handler": "checkout_vuln",
            "guard_status": "authenticated_only",
        },
        {
            "method": "POST",
            "path": "/api/checkout/safe",
            "file_path": "app/checkout.py",
            "line": 6,
            "handler": "checkout_safe_catalog_and_bounds",
            "guard_status": "authenticated_only",
        },
        {
            "method": "POST",
            "path": "/api/transfer/safe",
            "file_path": "app/checkout.py",
            "line": 13,
            "handler": "transfer_safe_decimal",
            "guard_status": "authenticated_only",
        },
        {
            "method": "POST",
            "path": "/api/transfer/vuln",
            "file_path": "app/checkout.py",
            "line": 18,
            "handler": "transfer_vuln",
            "guard_status": "authenticated_only",
        },
        {
            "method": "POST",
            "path": "/api/billing/pay-vuln",
            "file_path": "src/main/java/com/acme/BillingController.java",
            "line": 4,
            "handler": "payVuln",
            "guard_status": "authenticated_only",
        },
        {
            "method": "POST",
            "path": "/api/billing/pay-safe",
            "file_path": "src/main/java/com/acme/BillingController.java",
            "line": 7,
            "handler": "paySafe",
            "guard_status": "authenticated_only",
        },
        {
            "method": "POST",
            "path": "/api/go/charge-vuln",
            "file_path": "internal/checkout.go",
            "line": 2,
            "handler": "ChargeVuln",
            "guard_status": "authenticated_only",
        },
        {
            "method": "POST",
            "path": "/api/go/charge-safe",
            "file_path": "internal/checkout.go",
            "line": 6,
            "handler": "ChargeSafe",
            "guard_status": "authenticated_only",
        },
        {
            "method": "POST",
            "path": "/api/cart/vuln",
            "file_path": "web/cart.ts",
            "line": 1,
            "handler": "checkoutVuln",
            "guard_status": "authenticated_only",
        },
        {
            "method": "POST",
            "path": "/api/cart/safe",
            "file_path": "web/cart.ts",
            "line": 7,
            "handler": "checkoutSafe",
            "guard_status": "authenticated_only",
        },
    ]

    anomalies = analyze_business_logic_anomalies(tmp_path, routes)
    hits = _kinds_by_path(anomalies, "numeric_tampering")
    assert ("app/checkout.py", "/api/checkout/vuln") in hits
    assert ("app/checkout.py", "/api/transfer/vuln") in hits
    assert ("src/main/java/com/acme/BillingController.java", "/api/billing/pay-vuln") in hits
    assert ("internal/checkout.go", "/api/go/charge-vuln") in hits
    assert ("web/cart.ts", "/api/cart/vuln") in hits

    assert ("app/checkout.py", "/api/checkout/safe") not in hits
    assert ("app/checkout.py", "/api/transfer/safe") not in hits
    assert ("src/main/java/com/acme/BillingController.java", "/api/billing/pay-safe") not in hits
    assert ("internal/checkout.go", "/api/go/charge-safe") not in hits
    assert ("web/cart.ts", "/api/cart/safe") not in hits


# ---------------------------------------------------------------------------
# 5. build_business_logic_slice_seeds determinism & contract
# ---------------------------------------------------------------------------


def test_build_business_logic_slice_seeds_deterministic_and_complete():
    anoms_a = [
        {
            "anomaly_id": "bla-001",
            "kind": "numeric_tampering",
            "severity": "high",
            "method": "POST",
            "path": "/api/checkout",
            "file_path": "app/checkout.py",
            "line": 10,
            "peer_protected_ratio": None,
            "evidence": "unvalidated price",
            "cwe_id": "CWE-840",
        },
        {
            "anomaly_id": "bla-002",
            "kind": "mass_assignment_candidate",
            "severity": "medium",
            "method": "POST",
            "path": "/api/users",
            "file_path": "app/users.py",
            "line": 5,
            "peer_protected_ratio": None,
            "evidence": "direct body bind",
            "cwe_id": "CWE-915",
        },
        {
            "anomaly_id": "bla-003",
            "kind": "state_machine_skip",
            "severity": "high",
            "method": "POST",
            "path": "/api/checkout/pay",
            "file_path": "app/checkout.py",
            "line": 25,
            "peer_protected_ratio": None,
            "evidence": "no prior state check",
            "cwe_id": "CWE-841",
        },
    ]
    seeds_a = build_business_logic_slice_seeds({"business_logic_anomalies": anoms_a})
    seeds_b = build_business_logic_slice_seeds({"anomalies": list(reversed(anoms_a))})
    assert seeds_a == seeds_b
    assert len(seeds_a) == 2

    first, second = seeds_a
    assert set(first) == {
        "slice_type",
        "title",
        "priority",
        "target_files",
        "entry_points",
        "checklist",
    }
    assert first["slice_type"] == "business_logic"
    assert first["priority"] == "P0"
    assert first["target_files"] == ["app/checkout.py"]
    assert first["entry_points"] == ["POST /api/checkout", "POST /api/checkout/pay"]
    assert len(first["checklist"]) == 2
    assert "numeric_tampering" in first["title"]
    assert "state_machine_skip" in first["title"]

    assert second["priority"] == "P1"
    assert second["target_files"] == ["app/users.py"]
    assert second["entry_points"] == ["POST /api/users"]

    assert build_business_logic_slice_seeds({}) == []
    assert build_business_logic_slice_seeds({"business_logic_anomalies": []}) == []


# ---------------------------------------------------------------------------
# 6. Regression tests: Go named-handler lookup & _STATE_SQL_WHERE_GUARD_RE
# ---------------------------------------------------------------------------


def test_go_named_route_handler_lookup_avoids_adjacent_function(tmp_path: Path):
    _write(
        tmp_path,
        "internal/shop.go",
        "\n".join(
            [
                "package internal",
                "type User struct {",
                '    Name string `json:"name"`',
                '    Role string `json:"role"`',
                "}",
                "type Order struct {",
                "    ID     int64",
                "    Status string",
                "}",
                "type Handler struct{}",
                "func (h *Handler) RegisterRoutes(r *gin.Engine) {",
                '    r.POST("/api/orders/:id/pay", h.PayOrder)',
                '    r.POST("/api/orders/:id/external", ExternalHandler)',
                '    r.POST("/api/users/inline", func(c *gin.Context) {',
                "        var user User",
                "        c.ShouldBindJSON(&user)",
                "        db.Save(&user)",
                "    })",
                "}",
                "func SafeOrderCheck(c *gin.Context) {",
                "    var order Order",
                '    if order.Status != "pending" {',
                "        return",
                "    }",
                "    db.Save(&order)",
                "}",
                "func (h *Handler) PayOrder(c *gin.Context) {",
                '    id := c.Param("id")',
                "    var order Order",
                "    db.First(&order, id)",
                '    order.Status = "paid"',
                "    db.Save(&order)",
                "}",
            ]
        ),
    )

    matrix = extract_route_matrix(tmp_path)
    anomalies = analyze_business_logic_anomalies(tmp_path, matrix["routes"])
    _assert_no_host_path(anomalies, tmp_path)

    sm_hits = _kinds_by_path(anomalies, "state_machine_skip")
    ma_hits = _kinds_by_path(anomalies, "mass_assignment_candidate")

    # Named handler resolves to PayOrder directly (neither inline route nor SafeOrderCheck leaks in).
    assert ("internal/shop.go", "/api/orders/:id/pay") in sm_hits
    assert ("internal/shop.go", "/api/orders/:id/pay") not in ma_hits
    # Inline route still resolves normally.
    assert ("internal/shop.go", "/api/users/inline") in ma_hits
    # Unresolved named handler must not fall through into an adjacent inline route or function.
    assert ("internal/shop.go", "/api/orders/:id/external") not in ma_hits
    assert ("internal/shop.go", "/api/orders/:id/external") not in sm_hits


def test_go_named_route_handler_in_same_file_does_not_hit_following_inline_handler(tmp_path: Path):
    _write(
        tmp_path,
        "internal/routes.go",
        "\n".join(
            [
                "package internal",
                "type Order struct {",
                "    Status string",
                "}",
                "func RegisterRoutes(r *gin.Engine) {",
                '    r.POST("/api/orders/pay", PayOrder)',
                '    r.GET("/api/health", func(c *gin.Context) {',
                '        c.JSON(200, "ok")',
                "    })",
                "}",
                "func PayOrder(c *gin.Context) {",
                "    var order Order",
                '    order.Status = "paid"',
                "    db.Save(&order)",
                "}",
            ]
        ),
    )

    matrix = extract_route_matrix(tmp_path)
    anomalies = analyze_business_logic_anomalies(tmp_path, matrix["routes"])
    sm_hits = _kinds_by_path(anomalies, "state_machine_skip")
    assert ("internal/routes.go", "/api/orders/pay") in sm_hits


def test_state_sql_where_guard_does_not_suppress_across_separate_statements(tmp_path: Path):
    _write(
        tmp_path,
        "internal/orders_where.go",
        "\n".join(
            [
                "package internal",
                "func PayOrderGormWhereVuln(c *gin.Context) {",
                '    id := c.Param("id")',
                "    var order Order",
                '    db.Where("id = ?", id).First(&order)',
                '    order.Status = "paid"',
                "    db.Save(&order)",
                "}",
                "func PayOrderRawSqlNoStateVuln(c *gin.Context) {",
                '    id := c.Param("id")',
                "    var order Order",
                "    db.Exec(\"UPDATE orders SET status = 'paid' WHERE id = ?\", id)",
                '    order.Status = "paid"',
                "}",
                "func PayOrderNonStateUpdateVuln(c *gin.Context) {",
                '    id := c.Param("id")',
                "    var order Order",
                '    db.Exec("UPDATE orders SET paid_at = NOW() WHERE id = ?", id)',
                '    order.Status = "paid"',
                "}",
                "func PayOrderRawSqlSafe(c *gin.Context) {",
                '    id := c.Param("id")',
                "    db.Exec(\"UPDATE orders SET status = 'paid' WHERE id = ? AND status = 'pending'\", id)",
                "}",
                "func PayOrderRawSqlDirectWhereSafe(c *gin.Context) {",
                "    db.Exec(\"UPDATE orders SET status = 'paid' WHERE status = 'pending'\")",
                "}",
                "func PayOrderOrmWhereSafe(c *gin.Context) {",
                '    id := c.Param("id")',
                '    db.Model(&Order{}).Where("id = ? AND status = ?", id, "pending").Update("status", "paid")',
                "}",
            ]
        ),
    )
    _write(
        tmp_path,
        "app/orders_select.py",
        "\n".join(
            [
                "def pay_after_select_vuln(order_id):",
                '    order = db.execute("SELECT * FROM orders WHERE id = :id", {"id": order_id})',
                '    order.status = "paid"',
                "    db.commit()",
                "",
                "def pay_after_vuln_sql_and_py_check(order_id, flag):",
                "    db.execute(\"UPDATE orders SET status = 'paid' WHERE id = :id\", {'id': order_id})",
                "    if flag and order.status == 'paid':",
                "        return True",
                "",
                "def pay_multiline_sql_safe(order_id):",
                '    db.execute("""',
                "        UPDATE orders",
                "        SET status = 'paid'",
                "        WHERE id = :id",
                "          AND status = 'pending'",
                '    """, {"id": order_id})',
            ]
        ),
    )

    routes = [
        {
            "method": "POST",
            "path": "/api/orders/gorm-where-vuln",
            "file_path": "internal/orders_where.go",
            "line": 2,
            "handler": "PayOrderGormWhereVuln",
            "guard_status": "authenticated_only",
        },
        {
            "method": "POST",
            "path": "/api/orders/raw-sql-no-state-vuln",
            "file_path": "internal/orders_where.go",
            "line": 9,
            "handler": "PayOrderRawSqlNoStateVuln",
            "guard_status": "authenticated_only",
        },
        {
            "method": "POST",
            "path": "/api/orders/non-state-update-vuln",
            "file_path": "internal/orders_where.go",
            "line": 15,
            "handler": "PayOrderNonStateUpdateVuln",
            "guard_status": "authenticated_only",
        },
        {
            "method": "POST",
            "path": "/api/orders/raw-sql-safe",
            "file_path": "internal/orders_where.go",
            "line": 21,
            "handler": "PayOrderRawSqlSafe",
            "guard_status": "authenticated_only",
        },
        {
            "method": "POST",
            "path": "/api/orders/raw-sql-direct-safe",
            "file_path": "internal/orders_where.go",
            "line": 25,
            "handler": "PayOrderRawSqlDirectWhereSafe",
            "guard_status": "authenticated_only",
        },
        {
            "method": "POST",
            "path": "/api/orders/orm-where-safe",
            "file_path": "internal/orders_where.go",
            "line": 28,
            "handler": "PayOrderOrmWhereSafe",
            "guard_status": "authenticated_only",
        },
        {
            "method": "POST",
            "path": "/api/py/select-vuln",
            "file_path": "app/orders_select.py",
            "line": 1,
            "handler": "pay_after_select_vuln",
            "guard_status": "authenticated_only",
        },
        {
            "method": "POST",
            "path": "/api/py/and-eq-vuln",
            "file_path": "app/orders_select.py",
            "line": 6,
            "handler": "pay_after_vuln_sql_and_py_check",
            "guard_status": "authenticated_only",
        },
        {
            "method": "POST",
            "path": "/api/py/multiline-safe",
            "file_path": "app/orders_select.py",
            "line": 11,
            "handler": "pay_multiline_sql_safe",
            "guard_status": "authenticated_only",
        },
    ]

    anomalies = analyze_business_logic_anomalies(tmp_path, routes)
    hits = _kinds_by_path(anomalies, "state_machine_skip")

    assert ("internal/orders_where.go", "/api/orders/gorm-where-vuln") in hits
    assert ("internal/orders_where.go", "/api/orders/raw-sql-no-state-vuln") in hits
    assert ("internal/orders_where.go", "/api/orders/non-state-update-vuln") in hits
    assert ("app/orders_select.py", "/api/py/select-vuln") in hits
    assert ("app/orders_select.py", "/api/py/and-eq-vuln") in hits

    assert ("internal/orders_where.go", "/api/orders/raw-sql-safe") not in hits
    assert ("internal/orders_where.go", "/api/orders/raw-sql-direct-safe") not in hits
    assert ("internal/orders_where.go", "/api/orders/orm-where-safe") not in hits
    assert ("app/orders_select.py", "/api/py/multiline-safe") not in hits
