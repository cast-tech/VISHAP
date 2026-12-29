from __future__ import annotations

import asyncio
import json
import re
import tempfile
import threading
from pathlib import Path
from typing import Any

class JoernQueryError(RuntimeError):
    def __init__(self, query_preview: str, stdout: str):
        super().__init__(f"Joern query failed. Query started with: {query_preview[:200]!r}\nstdout: {stdout[:2000]}")
        self.stdout = stdout

def _load_vra_definitions() -> str:
    path = Path(__file__).resolve().parent.parent / "analysis" / "ValueRangeAnalysis.scala"
    lines = path.read_text(encoding="utf-8").splitlines()
    return "\n".join(l for l in lines if not l.strip().startswith("package "))

_VRA_DEFINITIONS = _load_vra_definitions()

def _load_nullability_definitions() -> str:
    path = Path(__file__).resolve().parent.parent / "analysis" / "NullabilityAnalysis.scala"
    lines = path.read_text(encoding="utf-8").splitlines()
    return "\n".join(l for l in lines if not l.strip().startswith("package "))

_NULLABILITY_DEFINITIONS = _load_nullability_definitions()

def _load_interprocedural_vra_definitions() -> str:
    path = Path(__file__).resolve().parent.parent / "analysis" / "InterproceduralVRA.scala"
    lines = path.read_text(encoding="utf-8").splitlines()
    return "\n".join(l for l in lines if not l.strip().startswith("package "))

_INTERPROCEDURAL_VRA_DEFINITIONS = _load_interprocedural_vra_definitions()

def _load_capacity_resolution_definitions() -> str:
    path = Path(__file__).resolve().parent.parent / "analysis" / "CapacityResolution.scala"
    lines = path.read_text(encoding="utf-8").splitlines()
    return "\n".join(l for l in lines if not l.strip().startswith("package "))

_CAPACITY_RESOLUTION_DEFINITIONS = _load_capacity_resolution_definitions()

def _load_llm_oracle_definitions() -> str:
    path = Path(__file__).resolve().parent.parent / "analysis" / "LLMOracle.scala"
    lines = path.read_text(encoding="utf-8").splitlines()
    return "\n".join(l for l in lines if not l.strip().startswith("package "))

_LLM_ORACLE_DEFINITIONS = _load_llm_oracle_definitions()

def _load_points_to_definitions() -> str:
    path = Path(__file__).resolve().parent.parent / "analysis" / "PointsToAnalysis.scala"
    lines = path.read_text(encoding="utf-8").splitlines()
    return "\n".join(l for l in lines if not l.strip().startswith("package "))

_POINTS_TO_ANALYSIS_DEFINITIONS = _load_points_to_definitions()

def _load_taint_summary_definitions() -> str:
    path = Path(__file__).resolve().parent.parent / "analysis" / "InterproceduralTaintSummary.scala"
    lines = path.read_text(encoding="utf-8").splitlines()
    return "\n".join(l for l in lines if not l.strip().startswith("package "))

_TAINT_SUMMARY_DEFINITIONS = _load_taint_summary_definitions()

def _load_checker_common_definitions() -> str:
    path = Path(__file__).resolve().parent.parent / "analysis" / "CheckerCommon.scala"
    lines = path.read_text(encoding="utf-8").splitlines()
    return "\n".join(l for l in lines if not l.strip().startswith("package "))

_CHECKER_COMMON_DEFINITIONS = _load_checker_common_definitions()

def _load_checker_dsl_definitions() -> str:
    path = Path(__file__).resolve().parent.parent / "analysis" / "CheckerDSL.scala"
    lines = path.read_text(encoding="utf-8").splitlines()
    return "\n".join(l for l in lines if not l.strip().startswith("package "))

_CHECKER_DSL_DEFINITIONS = _load_checker_dsl_definitions()

def _load_reachability_with_invariant_definitions() -> str:
    path = Path(__file__).resolve().parent.parent / "analysis" / "ReachabilityWithInvariant.scala"
    lines = path.read_text(encoding="utf-8").splitlines()
    return "\n".join(l for l in lines if not l.strip().startswith("package "))

_REACHABILITY_WITH_INVARIANT_DEFINITIONS = _load_reachability_with_invariant_definitions()

def _load_field_invariant_analysis_definitions() -> str:
    path = Path(__file__).resolve().parent.parent / "analysis" / "FieldInvariantAnalysis.scala"
    lines = path.read_text(encoding="utf-8").splitlines()
    return "\n".join(l for l in lines if not l.strip().startswith("package "))

_FIELD_INVARIANT_ANALYSIS_DEFINITIONS = _load_field_invariant_analysis_definitions()

def _load_function_summary_definitions() -> str:
    path = Path(__file__).resolve().parent.parent / "analysis" / "FunctionSummary.scala"
    lines = path.read_text(encoding="utf-8").splitlines()
    return "\n".join(l for l in lines if not l.strip().startswith("package "))

_FUNCTION_SUMMARY_DEFINITIONS = _load_function_summary_definitions()

_DEFINE_RE = re.compile(
    r"^\s*#\s*define\s+([A-Za-z_]\w*)\s+"
    r"(-?(?:0[xX][0-9a-fA-F]+|\d+))(?:[uUlL]{1,3})?"
    r"\s*(?:/\*.*?\*/\s*|//.*)?$"
)

_STRING_DEFINE_RE = re.compile(
    r'^\s*#\s*define\s+([A-Za-z_]\w*)\s+'
    r'L?"([^"\\]*(?:\\.[^"\\]*)*)"'
    r"\s*(?:/\*.*?\*/\s*|//.*)?$"
)

_DEFINE_IDENTIFIER_RE = re.compile(
    r"^\s*#\s*define\s+([A-Za-z_]\w*)\s+([A-Za-z_]\w*)"
    r"\s*(?:/\*.*?\*/\s*|//.*)?$"
)

def _scan_macro_constants(project_path: str, max_files: int = 20000) -> dict[str, int]:
    result: dict[str, int] = {}
    ambiguous: set[str] = set()
    root = Path(project_path)
    if not root.is_dir():
        return result
    exts = {".h", ".c", ".cpp", ".hpp", ".cc", ".hh"}
    count = 0
    for path in root.rglob("*"):
        if count >= max_files:
            break
        if not path.is_file() or path.suffix not in exts:
            continue
        count += 1
        try:
            text = path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        for line in text.splitlines():
            m = _DEFINE_RE.match(line)
            if not m:
                continue
            name, value_str = m.group(1), m.group(2)
            try:
                value = int(value_str, 16) if value_str.lower().lstrip("-").startswith("0x") else int(value_str)
            except ValueError:
                continue
            if name in result and result[name] != value:
                ambiguous.add(name)
            else:
                result[name] = value
    for name in ambiguous:
        del result[name]
    return result

def _scan_macro_string_lengths(project_path: str, max_files: int = 20000) -> dict[str, int]:
    result: dict[str, int] = {}
    ambiguous: set[str] = set()
    root = Path(project_path)
    if not root.is_dir():
        return result
    exts = {".h", ".c", ".cpp", ".hpp", ".cc", ".hh"}
    count = 0
    for path in root.rglob("*"):
        if count >= max_files:
            break
        if not path.is_file() or path.suffix not in exts:
            continue
        count += 1
        try:
            text = path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        for line in text.splitlines():
            m = _STRING_DEFINE_RE.match(line)
            if not m:
                continue
            name, length = m.group(1), len(m.group(2))
            if name in result and result[name] != length:
                ambiguous.add(name)
            else:
                result[name] = length
    for name in ambiguous:
        del result[name]
    return result

def _scan_macro_identifier_aliases(project_path: str, max_files: int = 20000) -> dict[str, str]:
    result: dict[str, str] = {}
    ambiguous: set[str] = set()
    root = Path(project_path)
    if not root.is_dir():
        return result
    exts = {".h", ".c", ".cpp", ".hpp", ".cc", ".hh"}
    count = 0
    for path in root.rglob("*"):
        if count >= max_files:
            break
        if not path.is_file() or path.suffix not in exts:
            continue
        count += 1
        try:
            text = path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        for line in text.splitlines():
            m = _DEFINE_IDENTIFIER_RE.match(line)
            if not m:
                continue
            name, target = m.group(1), m.group(2)
            if name in result and result[name] != target:
                ambiguous.add(name)
            else:
                result[name] = target
    for name in ambiguous:
        del result[name]
    return result

def _extract_param_names(sig: str) -> list[str | None]:
    paren_start = sig.find("(")
    if paren_start == -1:
        return []
    depth = 0
    paren_end = None
    for i in range(paren_start, len(sig)):
        if sig[i] == "(":
            depth += 1
        elif sig[i] == ")":
            depth -= 1
            if depth == 0:
                paren_end = i
                break
    if paren_end is None:
        return []
    param_list_str = sig[paren_start + 1 : paren_end]

    parts: list[str] = []
    depth = 0
    current: list[str] = []
    for ch in param_list_str:
        if ch in "([":
            depth += 1
        elif ch in ")]":
            depth -= 1
        if ch == "," and depth == 0:
            parts.append("".join(current))
            current = []
        else:
            current.append(ch)
    if current:
        parts.append("".join(current))

    names: list[str | None] = []
    for part in parts:
        part = part.strip()
        if part in ("", "void", "..."):
            names.append(None)
            continue
        fp_match = re.search(r"\(\s*\*\s*([A-Za-z_]\w*)\s*\)", part)
        if fp_match:
            names.append(fp_match.group(1))
            continue
        part_no_array = re.sub(r"\[[^\]]*\]\s*$", "", part).strip()
        m = re.search(r"([A-Za-z_]\w*)\s*$", part_no_array)
        if not m:
            names.append(None)
            continue
        prefix = part_no_array[: m.start()].strip()
        names.append(m.group(1) if prefix else None)
    return names

def _run_with_timeout(fn, timeout: float):
    box: dict[str, Any] = {}

    def target():
        try:
            box["value"] = fn()
        except Exception as e:
            box["error"] = e

    t = threading.Thread(target=target, daemon=True)
    t.start()
    t.join(timeout)
    if t.is_alive():
        raise TimeoutError(f"joern-server did not respond within {timeout}s")
    if "error" in box:
        raise box["error"]
    return box["value"]

class JoernServerClient:

    def __init__(self, host: str = "127.0.0.1", port: int = 8080, query_timeout_sec: float = 120):
        self._endpoint = f"{host}:{port}"
        self._query_timeout_sec = query_timeout_sec

    def _execute_once(self, query: str) -> dict[str, Any]:
        from cpgqls_client import CPGQLSClient

        loop = asyncio.new_event_loop()
        try:
            client = CPGQLSClient(self._endpoint, event_loop=loop)

            async def _send_query_uncapped():
                endpoint = client.connect_endpoint()
                async with client._transport.connect(endpoint) as ws_conn:
                    connected_msg = await ws_conn.recv()
                    if connected_msg != CPGQLSClient.CPGQLS_MSG_CONNECTED:
                        raise Exception("Received unexpected first message on websocket endpoint")
                    post_endpoint = client.post_query_endpoint()
                    post_res = client._transport.post(post_endpoint, json={"query": query}, auth=client._auth_creds)
                    if post_res.status_code == 401:
                        raise Exception("Basic authentication failed")
                    elif post_res.status_code != 200:
                        raise Exception("Could not post query to the HTTP endpoint of the server")
                    await asyncio.wait_for(ws_conn.recv(), timeout=self._query_timeout_sec)
                    result_endpoint = client.get_result_endpoint(post_res.json()["uuid"])
                    get_res = client._transport.get(result_endpoint, auth=client._auth_creds)
                    if get_res.status_code != 200:
                        raise Exception("Could not retrieve query result via the HTTP endpoint of the server")
                    return get_res.json()

            return loop.run_until_complete(_send_query_uncapped())
        finally:
            loop.close()

    def health_check(self, timeout: float = 5) -> bool:
        try:
            res = _run_with_timeout(lambda: self._execute_once("1+1"), timeout)
            return bool(res.get("success"))
        except Exception:
            return False

    def _execute(self, query: str) -> dict[str, Any]:
        try:
            res = _run_with_timeout(lambda: self._execute_once(query), self._query_timeout_sec)
        except TimeoutError as e:
            raise JoernQueryError(query, str(e)) from e
        if not res.get("success"):
            raise JoernQueryError(query, res.get("stdout", ""))
        return res

    _UNCAUGHT_RE = re.compile(
        r"^(?:[A-Za-z_$][\w$]*\.)+[A-Za-z_$][\w$]*(?:Exception|Error)\b.*\n(?:\s+at |\s+\.\.\. \d+ elided)",
        re.M,
    )
    _ANSI_RE = re.compile(r"\x1b\[[0-9;]*m")

    def _execute_checker(self, query: str) -> dict[str, Any]:
        res = self._execute(query)
        out = self._ANSI_RE.sub("", res.get("stdout", "") or "")
        m = self._UNCAUGHT_RE.search(out)
        if m:
            raise JoernQueryError(query, "uncaught exception in checker script: " + out[m.start():m.start() + 2000])
        return res

    def import_cpg(self, cpg_bin_path: str, project_path: str | None = None) -> None:
        escaped = str(cpg_bin_path).replace("\\", "\\\\").replace('"', '\\"')
        self._execute(
            f'''
            importCpg("{escaped}")
            {{
              val __vishapCleanup = new flatgraph.DiffGraphBuilder(cpg.graph.schema)
              cpg.local.filter(_.typeFullName == "ANY").foreach(l => __vishapCleanup.removeNode(l))
              flatgraph.DiffGraphApplier.applyDiff(cpg.graph, __vishapCleanup)
            }}
            {_VRA_DEFINITIONS}
            {_NULLABILITY_DEFINITIONS}
            '''
        )
        # Order matters: later modules reference earlier ones by qualified name.
        self._inject_interprocedural_vra()
        self._repair_unnamed_parameters()
        self._inject_macro_constants(project_path)
        self._bind_vra_macro_constant_resolver()
        self._inject_llm_oracle()
        self._inject_capacity_resolution()
        self._inject_points_to_analysis()
        self._inject_taint_summary()
        self._inject_checker_common()
        self._inject_checker_dsl()
        self._inject_reachability_with_invariant()
        self._inject_field_invariant_analysis()
        self._inject_function_summary()

    def _inject_interprocedural_vra(self) -> None:
        self._execute(_INTERPROCEDURAL_VRA_DEFINITIONS)

    def set_interprocedural_vra_closed_program(self, value: bool) -> None:
        self._execute(f"InterproceduralVRA.assumeClosedProgram = {'true' if value else 'false'}")

    def set_wide_open_taint_sources(self, value: bool) -> None:
        self._execute("CheckerCommon.wideOpenTaintSources = " + ("true" if value else "false"))

    def set_relay_call_depth_cap(self, depth: int | None) -> None:
        value = "None" if depth is None else f"Some({depth})"
        self._execute(f"CheckerCommon.relayCallDepthCap = {value}")

    def set_main_pass_sink_chunk(self, k: int | None) -> None:
        value = "None" if k is None else f"Some({k})"
        self._execute(f"CheckerCommon.mainPassSinkChunk = {value}")

    def set_main_pass_call_depth_cap(self, depth: int | None) -> None:
        value = "None" if depth is None else f"Some({depth})"
        self._execute(f"CheckerCommon.mainPassCallDepthCap = {value}")

    def _inject_llm_oracle(self) -> None:
        self._execute(_LLM_ORACLE_DEFINITIONS)

    def _inject_capacity_resolution(self) -> None:
        self._execute(_CAPACITY_RESOLUTION_DEFINITIONS)

    def _inject_points_to_analysis(self) -> None:
        self._execute(_POINTS_TO_ANALYSIS_DEFINITIONS)

    def _inject_taint_summary(self) -> None:
        self._execute(_TAINT_SUMMARY_DEFINITIONS)

    def _inject_checker_common(self) -> None:
        self._execute(_CHECKER_COMMON_DEFINITIONS)

    def _inject_checker_dsl(self) -> None:
        self._execute(_CHECKER_DSL_DEFINITIONS)

    def _inject_reachability_with_invariant(self) -> None:
        self._execute(_REACHABILITY_WITH_INVARIANT_DEFINITIONS)

    def _inject_field_invariant_analysis(self) -> None:
        self._execute(_FIELD_INVARIANT_ANALYSIS_DEFINITIONS)

    def _inject_function_summary(self) -> None:
        self._execute(_FUNCTION_SUMMARY_DEFINITIONS)

    def _inject_macro_constants(self, project_path: str | None) -> None:
        macros = _scan_macro_constants(project_path) if project_path else {}
        string_macros = _scan_macro_string_lengths(project_path) if project_path else {}
        identifier_macros = _scan_macro_identifier_aliases(project_path) if project_path else {}
        macros_file = Path(tempfile.gettempdir()) / "vishap_macro_constants.txt"
        string_macros_file = Path(tempfile.gettempdir()) / "vishap_macro_string_lengths.txt"
        identifier_macros_file = Path(tempfile.gettempdir()) / "vishap_macro_identifier_aliases.txt"
        payload = "###M###".join(f"{name}:::{value}" for name, value in macros.items())
        string_payload = "###M###".join(f"{name}:::{value}" for name, value in string_macros.items())
        identifier_payload = "###M###".join(f"{name}:::{value}" for name, value in identifier_macros.items())
        macros_file.write_text(payload, encoding="utf-8")
        string_macros_file.write_text(string_payload, encoding="utf-8")
        identifier_macros_file.write_text(identifier_payload, encoding="utf-8")
        try:
            self._execute(
                f'''
                object MacroConstants {{
                  private val map: Map[String, Long] = {{
                    val raw = scala.io.Source.fromFile("{macros_file.as_posix()}").mkString
                    if (raw.isEmpty) Map.empty[String, Long]
                    else raw.split("###M###").flatMap {{ row =>
                      val parts = row.split(":::", 2)
                      if (parts.length == 2) scala.util.Try(parts(1).toLong).toOption.map(v => parts(0) -> v) else None
                    }}.toMap
                  }}
                  def valueOf(name: String): Option[Long] = map.get(name)
                }}
                object MacroStringLengths {{
                  private val map: Map[String, Int] = {{
                    val raw = scala.io.Source.fromFile("{string_macros_file.as_posix()}").mkString
                    if (raw.isEmpty) Map.empty[String, Int]
                    else raw.split("###M###").flatMap {{ row =>
                      val parts = row.split(":::", 2)
                      if (parts.length == 2) scala.util.Try(parts(1).toInt).toOption.map(v => parts(0) -> v) else None
                    }}.toMap
                  }}
                  def valueOf(name: String): Option[Int] = map.get(name)
                }}
                object MacroIdentifierAliases {{
                  private val map: Map[String, String] = {{
                    val raw = scala.io.Source.fromFile("{identifier_macros_file.as_posix()}").mkString
                    if (raw.isEmpty) Map.empty[String, String]
                    else raw.split("###M###").flatMap {{ row =>
                      val parts = row.split(":::", 2)
                      if (parts.length == 2) Some(parts(0) -> parts(1)) else None
                    }}.toMap
                  }}
                  def valueOf(name: String): Option[String] = map.get(name)
                }}
                MacroConstants.valueOf("__vishap_force_init__")
                MacroStringLengths.valueOf("__vishap_force_init__")
                MacroIdentifierAliases.valueOf("__vishap_force_init__")
                '''
            )
        finally:
            macros_file.unlink(missing_ok=True)
            string_macros_file.unlink(missing_ok=True)
            identifier_macros_file.unlink(missing_ok=True)

    def _bind_vra_macro_constant_resolver(self) -> None:
        try:
            self._execute("IntraproceduralVRA.macroConstantResolver = (name: String) => MacroConstants.valueOf(name)")
        except Exception:
            pass

    def _repair_unnamed_parameters(self) -> None:
        candidates_file = Path(tempfile.gettempdir()) / "vishap_param_repair_candidates.txt"
        candidates_file.unlink(missing_ok=True)
        candidates_query = f'''
        {{
          val rows = cpg.method.filter(m => m.parameter.name("").nonEmpty && !(m.parameter.size == 1 && m.parameter.typeFullName.headOption.contains("void"))).flatMap {{ m =>
            val braceChar = 123.toChar
            val sig = m.code.takeWhile(c => c != braceChar)
            m.parameter.filter(_.name == "").map(p => p.id().toString + ":::" + p.index.toString + ":::" + sig)
          }}.l
          java.nio.file.Files.write(java.nio.file.Paths.get("{candidates_file.as_posix()}"), rows.mkString("###ROW###").getBytes("UTF-8"))
          rows.size
        }}
        '''
        self._execute(candidates_query)
        if not candidates_file.exists():
            return
        content = candidates_file.read_text(encoding="utf-8")
        candidates_file.unlink(missing_ok=True)
        if not content:
            return

        sig_cache: dict[str, list[str | None]] = {}
        updates: list[tuple[str, str]] = []
        for row in content.split("###ROW###"):
            parts = row.split(":::", 2)
            if len(parts) != 3:
                continue
            param_id, index_str, sig = parts
            try:
                index = int(index_str)
            except ValueError:
                continue
            if sig not in sig_cache:
                sig_cache[sig] = _extract_param_names(sig)
            names = sig_cache[sig]
            if not (0 <= index - 1 < len(names)):
                continue
            name = names[index - 1]
            if not name or not re.fullmatch(r"[A-Za-z_]\w*", name):
                continue
            updates.append((param_id, name))

        if not updates:
            return

        updates_file = Path(tempfile.gettempdir()) / "vishap_param_repair_updates.txt"
        updates_file.write_text(
            "###U###".join(f"{pid}:::{name}" for pid, name in updates), encoding="utf-8"
        )
        apply_query = f'''
        {{
          val lines = scala.io.Source.fromFile("{updates_file.as_posix()}").mkString
          val pairs = lines.split("###U###").flatMap {{ row =>
            val parts = row.split(":::", 2)
            if (parts.length == 2) Some((parts(0).toLong, parts(1))) else None
          }}
          val builder = new flatgraph.DiffGraphBuilder(cpg.graph.schema)
          pairs.foreach {{ case (id, name) =>
            cpg.parameter.id(id).headOption.foreach(p => builder.setNodeProperty(p, "NAME", name))
          }}
          flatgraph.DiffGraphApplier.applyDiff(cpg.graph, builder)
          pairs.length
        }}
        '''
        try:
            self._execute(apply_query)
        finally:
            updates_file.unlink(missing_ok=True)

    def run_query_to_json(
        self,
        query_text: str,
        out_file: Path,
        max_call_depth: int | None = None,
        oracle_sites_file: Path | None = None,
        oracle_facts_file: Path | None = None,
    ) -> list[dict[str, Any]]:
        out_file.parent.mkdir(parents=True, exist_ok=True)
        if out_file.exists():
            out_file.unlink()

        escaped_path = str(out_file).replace("\\", "\\\\").replace('"', '\\"')
        substituted = query_text.replace("__VISHAP_OUT_FILE__", escaped_path)
        escaped_sites = str(oracle_sites_file).replace("\\", "\\\\").replace('"', '\\"') if oracle_sites_file else ""
        escaped_facts = str(oracle_facts_file).replace("\\", "\\\\").replace('"', '\\"') if oracle_facts_file else ""
        substituted = substituted.replace("__VISHAP_ORACLE_SITES_FILE__", escaped_sites)
        substituted = substituted.replace("__VISHAP_ORACLE_FACTS_FILE__", escaped_facts)
        if max_call_depth is not None:
            substituted = (
                "{\n"
                "  import io.joern.dataflowengineoss.queryengine.{EngineContext, EngineConfig}\n"
                f"  implicit val engineContext: EngineContext = EngineContext(config = EngineConfig(maxCallDepth = {max_call_depth}))\n"
                f"{substituted}\n"
                "}"
            )
        self._execute_checker(substituted)

        if not out_file.exists():
            raise JoernQueryError(query_text, "query reported success but did not write an output file")
        with open(out_file, encoding="utf-8") as f:
            return json.load(f)

    def run_query_to_file(
        self,
        query_text: str,
        out_file: Path,
        max_call_depth: int | None = None,
        oracle_sites_file: Path | None = None,
        oracle_facts_file: Path | None = None,
    ) -> Path:
        out_file.parent.mkdir(parents=True, exist_ok=True)
        if out_file.exists():
            out_file.unlink()

        escaped_path = str(out_file).replace("\\", "\\\\").replace('"', '\\"')
        substituted = query_text.replace("__VISHAP_OUT_FILE__", escaped_path)
        escaped_sites = str(oracle_sites_file).replace("\\", "\\\\").replace('"', '\\"') if oracle_sites_file else ""
        escaped_facts = str(oracle_facts_file).replace("\\", "\\\\").replace('"', '\\"') if oracle_facts_file else ""
        substituted = substituted.replace("__VISHAP_ORACLE_SITES_FILE__", escaped_sites)
        substituted = substituted.replace("__VISHAP_ORACLE_FACTS_FILE__", escaped_facts)
        if max_call_depth is not None:
            substituted = (
                "{\n"
                "  import io.joern.dataflowengineoss.queryengine.{EngineContext, EngineConfig}\n"
                f"  implicit val engineContext: EngineContext = EngineContext(config = EngineConfig(maxCallDepth = {max_call_depth}))\n"
                f"{substituted}\n"
                "}"
            )
        self._execute_checker(substituted)

        if not out_file.exists():
            raise JoernQueryError(query_text, "query reported success but did not write an output file")
        return out_file
