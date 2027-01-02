"""TypeScript / Node.js and PHP enterprise call-chain bridges.

Zero imports from ``call_chain_engine`` (duck-types ``CallSupergraph`` helpers).

TypeScript / Node.js bridges:
- Next.js ``"use server"`` Server Actions (file-level and inline function-level):
  marks exported async actions as external entrypoints and links imported/JSX
  call sites (``action={fn}``, ``formAction={fn}``, ``useActionState``, direct
  calls) to the action symbol as ``async_task``.
- NestJS constructor & property DI (``constructor(private readonly svc: Foo)``,
  ``@Inject(...)``, ``@Module`` ``provide``/``useClass`` bindings), ``@UseGuards``
  / ``@UsePipes`` middleware & guard attachment, ``EventEmitter2``
  (``@OnEvent`` <-> ``emit``/``emitAsync`` as ``event_topic``), and Bull/BullMQ
  (``@InjectQueue``/``new Queue`` + ``queue.add``/``addBulk`` -> ``@Processor``
  ``@Process`` / ``WorkerHost.process`` / ``new Worker`` / ``queue.process`` as
  ``async_task``).

PHP bridges:
- ThinkPHP ``Route::rule/get/post/put/patch/delete/any`` -> controller action
  entrypoints (supporting ``Controller/action``, ``module/Controller/action``,
  ``Controller@action``, ``[Controller::class, 'action']``, and chained
  ``->middleware(...)``), plus ``Db::query`` / ``Db::execute`` / ``whereRaw``
  dynamic SQL metadata with strict parameterized-binding negative filtering.
- Laravel ``Job::dispatch*`` / ``Bus::dispatch*`` / ``dispatch(...)`` ->
  ``Job::handle`` (``async_task``), ``Event::listen`` / ``$listen`` /
  ``event(new FooEvent(...))`` / ``Event::dispatch`` -> ``Listener::handle``
  (``event_topic``), and Controller ``__construct`` ``$this->middleware(...)``
  (respecting ``->only(...)`` and ``->except(...)``) -> ``middleware`` edges &
  auth guard attachment.

Implementation lives in :mod:`app.services.audit_engine.call_chain_bridges.node_php_pkg`;
this module is a thin backward-compatible facade re-exporting all public and
internal symbols.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

from .node_php_pkg import (
    _BULL_INJECT_QUEUE_RE,
    _BULL_NEW_QUEUE_RE,
    _BULL_NEW_WORKER_RE,
    _BULL_PROCESS_DEC_RE,
    _BULL_PROCESSOR_RE,
    _BULL_QUEUE_ADD_RE,
    _BULL_QUEUE_PROCESS_RE,
    _BULL_THIS_QUEUE_RE,
    _LARAVEL_AUTH_MW_RE,
    _LARAVEL_BUS_CHAIN_RE,
    _LARAVEL_BUS_DISPATCH_RE,
    _LARAVEL_CTRL_MW_RE,
    _LARAVEL_EVENT_CALL_RE,
    _LARAVEL_EVENT_LISTEN_RE,
    _LARAVEL_JOB_STATIC_DISPATCH_RE,
    _LARAVEL_KERNEL_ALIAS_RE,
    _LARAVEL_LISTEN_MAP_RE,
    _NEST_CTOR_PARAM_RE,
    _NEST_CTOR_PROP_RE,
    _NEST_EMIT_CONST_RE,
    _NEST_EMIT_LITERAL_RE,
    _NEST_INJECT_PARAM_RE,
    _NEST_ON_EVENT_ARRAY_RE,
    _NEST_ON_EVENT_CONST_RE,
    _NEST_ON_EVENT_SINGLE_RE,
    _NEST_PROVIDER_OBJ_RE,
    _NEST_ROUTE_DEC_RE,
    _NEST_THIS_ASSIGN_VAR_RE,
    _NEST_THIS_CALL_RE,
    _NEST_USE_GUARDS_RE,
    _NEST_USE_PIPES_RE,
    _NEXT_HOOK_ACTION_RE,
    _NEXT_JSX_ACTION_RE,
    _PHP_NEW_CLASS_RE,
    _PHP_PREPARE_RE,
    _PHP_ROUTE_MW_RE,
    _PHP_ROUTE_RE,
    _PHP_SAFE_GUARD_RE,
    _PHP_SQL_VAR_ASSIGN_RE,
    _PHP_STATIC_SQL_CALL_RE,
    _PHP_TYPE_HINT_RE,
    _PHP_VAR_NEW_RE,
    _SKIP_CALLEE_NAMES,
    _TS_CALL_SITE_RE,
    _TS_CONST_STR_RE,
    _TS_EXPORT_ASYNC_RE,
    _TS_EXPORT_DEFAULT_ID_RE,
    _TS_EXPORT_LIST_RE,
    _TS_PRISMA_SAFE_RE,
    _TS_PRISMA_UNSAFE_RE,
    _TS_ZOD_PARSE_RE,
    _USE_SERVER_LINE_RE,
    _add_edge,
    _add_guard,
    _apply_php_bridges,
    _apply_ts_node_bridges,
    _decorator_blob,
    _extract_balanced_parens,
    _extract_inline_callback_targets,
    _file_has_top_level_use_server,
    _file_symbols,
    _get_lines,
    _is_static_php_string_expr,
    _np_attr,
    _parse_php_middleware_targets,
    _parse_php_string_list,
    _record_metadata,
    _resolve_php_class_id,
    _resolve_php_method_id,
    _split_top_level_args,
    _strip_php_type,
    _strip_quotes,
    _symbol_has_inline_use_server,
    _wildcard_event_matches,
    apply_node_php_bridges,
)

if TYPE_CHECKING:
    from .node_php_pkg.helpers import _PhpBridgeGraph as _PhpBridgeGraph

__all__ = [
    "_np_attr",
    "_USE_SERVER_LINE_RE",
    "_TS_EXPORT_ASYNC_RE",
    "_TS_EXPORT_LIST_RE",
    "_TS_EXPORT_DEFAULT_ID_RE",
    "_NEXT_JSX_ACTION_RE",
    "_NEXT_HOOK_ACTION_RE",
    "_TS_CALL_SITE_RE",
    "_NEST_INJECT_PARAM_RE",
    "_NEST_CTOR_PROP_RE",
    "_NEST_CTOR_PARAM_RE",
    "_NEST_THIS_ASSIGN_VAR_RE",
    "_NEST_THIS_CALL_RE",
    "_NEST_PROVIDER_OBJ_RE",
    "_NEST_USE_GUARDS_RE",
    "_NEST_USE_PIPES_RE",
    "_NEST_ROUTE_DEC_RE",
    "_NEST_ON_EVENT_SINGLE_RE",
    "_NEST_ON_EVENT_ARRAY_RE",
    "_NEST_ON_EVENT_CONST_RE",
    "_NEST_EMIT_LITERAL_RE",
    "_NEST_EMIT_CONST_RE",
    "_TS_CONST_STR_RE",
    "_BULL_INJECT_QUEUE_RE",
    "_BULL_NEW_QUEUE_RE",
    "_BULL_THIS_QUEUE_RE",
    "_BULL_PROCESSOR_RE",
    "_BULL_PROCESS_DEC_RE",
    "_BULL_QUEUE_ADD_RE",
    "_BULL_NEW_WORKER_RE",
    "_BULL_QUEUE_PROCESS_RE",
    "_TS_ZOD_PARSE_RE",
    "_TS_PRISMA_SAFE_RE",
    "_TS_PRISMA_UNSAFE_RE",
    "_PHP_ROUTE_RE",
    "_PHP_ROUTE_MW_RE",
    "_PHP_STATIC_SQL_CALL_RE",
    "_PHP_SQL_VAR_ASSIGN_RE",
    "_PHP_PREPARE_RE",
    "_PHP_SAFE_GUARD_RE",
    "_LARAVEL_JOB_STATIC_DISPATCH_RE",
    "_LARAVEL_BUS_DISPATCH_RE",
    "_LARAVEL_BUS_CHAIN_RE",
    "_PHP_NEW_CLASS_RE",
    "_PHP_VAR_NEW_RE",
    "_LARAVEL_EVENT_LISTEN_RE",
    "_LARAVEL_EVENT_CALL_RE",
    "_LARAVEL_LISTEN_MAP_RE",
    "_LARAVEL_CTRL_MW_RE",
    "_LARAVEL_KERNEL_ALIAS_RE",
    "_LARAVEL_AUTH_MW_RE",
    "_PHP_TYPE_HINT_RE",
    "_SKIP_CALLEE_NAMES",
    "_add_edge",
    "_add_guard",
    "_record_metadata",
    "_file_symbols",
    "_get_lines",
    "_extract_balanced_parens",
    "_split_top_level_args",
    "_strip_php_type",
    "_strip_quotes",
    "_is_static_php_string_expr",
    "_resolve_php_class_id",
    "_resolve_php_method_id",
    "_file_has_top_level_use_server",
    "_symbol_has_inline_use_server",
    "_wildcard_event_matches",
    "_decorator_blob",
    "_extract_inline_callback_targets",
    "_parse_php_string_list",
    "_parse_php_middleware_targets",
    "_apply_ts_node_bridges",
    "_apply_php_bridges",
    "apply_node_php_bridges",
]
