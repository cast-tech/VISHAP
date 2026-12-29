// CWE-134: uncontrolled format string.
import io.shiftleft.codepropertygraph.generated.nodes.{Call, Expression, Identifier, Literal, Method, MethodParameterIn}
import CheckerCommon._
import CheckerDSL._

val emitter = new Emitter("__VISHAP_OUT_FILE__")
def recordFormatAmbiguous(sinkLine: Int, identName: String, m: Method, question: String): (String, Int) = {
  LLMOracle.recordAmbiguous(sinkLine, identName, m, "format_string_safety", question)
  (identName, sinkLine)
}

def isExternalInputCallName(name: String): Boolean =
  name == "rand" || name == "getenv" ||
    MacroIdentifierAliases.valueOf(name).exists(a => a == "rand" || a == "getenv")

lazy val externalInputSourceMaterialized: List[io.shiftleft.codepropertygraph.generated.nodes.CfgNode] = (
  cpg.call.filter(c => c.name == "fgets" || c.name == "fgetws").argument(1).flatMap(a => a :: bufferBaseIdentifier(a).filter(_.id() != a.id()).toList) ++
  cpg.call.filter(_.name == "fscanf").argument(3).flatMap(a => a :: bufferBaseIdentifier(a).filter(_.id() != a.id()).toList) ++
  cpg.call.filter(_.name == "recv").argument(2).flatMap(a => a :: bufferBaseIdentifier(a).filter(_.id() != a.id()).toList) ++
  cpg.call.filter(c => isExternalInputCallName(c.name))
).l
def externalInputSource: Iterator[io.shiftleft.codepropertygraph.generated.nodes.CfgNode] = externalInputSourceMaterialized.iterator
lazy val sourceMaterialized: List[io.shiftleft.codepropertygraph.generated.nodes.CfgNode] = (cpg.method.parameter ++ externalInputSource).l
def source: Iterator[io.shiftleft.codepropertygraph.generated.nodes.CfgNode] = sourceMaterialized.iterator

def isForwardedWrapperFormat(a: Expression): Boolean = a match {
  case i: Identifier => i.method.parameter.name(i.name).nonEmpty &&
    i.method.parameter.exists(p => p.isVariadic || p.typeFullName.contains("va_list"))
  case _ => false
}

def isPlainFormatParam(a: Expression): Boolean = a match {
  case i: Identifier => i.method.parameter.name(i.name).nonEmpty
  case _ => false
}

def gettextMsgidPositions(name: String): Set[Int] = name match {
  case "_" | "gettext"            => Set(1)
  case "dgettext" | "dcgettext"   => Set(2)
  case "ngettext"                 => Set(1, 2)
  case "dngettext" | "dcngettext" => Set(2, 3)
  case _                          => Set.empty
}
def isSafeLiteralFormat(e: Expression, depth: Int = 0): Boolean = if (depth > 5) false else e match {
  case _: Literal => true
  case c: Call if c.name == "<operator>.conditional" && c.argument.l.size == 3 =>
    isSafeLiteralFormat(c.argument(2).asInstanceOf[Expression], depth + 1) &&
      isSafeLiteralFormat(c.argument(3).asInstanceOf[Expression], depth + 1)
  case c: Call if gettextMsgidPositions(c.name).nonEmpty =>
    val positions = gettextMsgidPositions(c.name)
    val args = c.argument.l
    positions.forall(p => args.find(_.argumentIndex == p).exists(a => isSafeLiteralFormat(a, depth + 1)))
  case c: Call if c.name == "<operator>.cast" => c.argument.l.lastOption.exists(a => isSafeLiteralFormat(a, depth + 1))
  case _ => false
}

val safeWrapperMemo = scala.collection.mutable.Map.empty[Long, Boolean]
def isSafeForwardingWrapper(a: Expression, depth: Int = 0): Boolean = a match {
  case i: Identifier if depth <= 3 && (isForwardedWrapperFormat(i) || isPlainFormatParam(i)) =>
    val m = i.method
    safeWrapperMemo.getOrElseUpdate(m.id(), {
      m.parameter.name(i.name).l.headOption.forall { p =>
        val sites = callSitesIntoIncludingDeclOnlySiblings(m)
        sites.nonEmpty && sites.forall { call =>
          call.argument.l.find(_.argumentIndex == p.index).forall {
            case fmtArg if isSafeLiteralFormat(fmtArg) => true
            case fmtArg: Identifier if Set("__func__", "__FUNCTION__", "__PRETTY_FUNCTION__").contains(fmtArg.name) => true
            case fmtArg: Identifier => isSafeForwardingWrapper(fmtArg, depth + 1)
            case _ => false
          }
        }
      }
    })
  case _ => false
}

def sink =
  (cpg.call.name("printf", "vprintf", "wprintf", "vwprintf").argument(1) ++
  cpg.call.name("fprintf", "sprintf", "vfprintf", "vsprintf", "fwprintf", "vfwprintf").argument(2) ++
  cpg.call.name("snprintf", "vsnprintf", "swprintf", "vswprintf", "_vsnwprintf").argument(3)).filterNot(a => isSafeForwardingWrapper(a) || isSafeLiteralFormat(a)) ++
  cpg.call.name("syslog").argument(2).filterNot(isSafeLiteralFormat(_)) ++
  cpg.call.name("BIO_printf", "BIO_vprintf", "av_bprintf").argument(2).filterNot(a => isSafeLiteralFormat(a) || isForwardedWrapperFormat(a)) ++
  cpg.call.name("BIO_snprintf", "ERR_raise_data", "av_log", "av_vlog").argument(3).filterNot(a => isSafeLiteralFormat(a) || isForwardedWrapperFormat(a))
lazy val sinkMaterialized: List[Expression] = sink.l

import PointsToQueryApi._
new PointsToCpgPass(cpg).createAndApply()

val discovery = TaintPipeline(m => if (CheckerCommon.useWideOpenSources) source else CheckerDSL.adaptiveSource(m), sinkMaterialized).relay(SameFunctionAlias).discover()

def appendFunctions = Set("strcat", "strncat", "wcscat", "wcsncat")

lazy val appendTaintedBuffers: List[(String, Method, Int)] = cpg.call.name(appendFunctions.toSeq: _*).l.flatMap { call =>
  val args = call.argument.l
  if (args.size < 2) None
  else bufferBaseName(args(0)).flatMap { destBase =>
    val srcTainted = Iterator.single(args(1)).reachableByFlows(source).nonEmpty
    if (srcTainted) Some((destBase, call.method, call.lineNumber.getOrElse(Int.MinValue))) else None
  }
}

def isConcatSourceExternal(src: Expression, m: Method, beforeLine: Int): Boolean = src match {
  case call: Call if isExternalInputCallName(call.name) => true
  case i: Identifier =>
    m.ast.isCall.filter(_.name == "<operator>.assignment").l
      .filter(a => a.lineNumber.getOrElse(Int.MaxValue) < beforeLine &&
        a.argument.l.headOption.exists { case t: Identifier => t.name == i.name; case _ => false })
      .sortBy(_.lineNumber.getOrElse(Int.MaxValue)).lastOption
      .exists(_.argument.l.drop(1).headOption.exists {
        case call: Call => isExternalInputCallName(call.name)
        case _ => false
      })
  case _ => false
}

def externalInputBufferNames(m: Method): Set[String] =
  (m.ast.isCall.name("recv").argument(2).flatMap(bufferBaseName).l ++
   m.ast.isCall.name("fgets", "fgetws").argument(1).flatMap(bufferBaseName).l ++
   m.ast.isCall.name("fscanf").argument(3).flatMap(bufferBaseName).l ++
   m.ast.isCall.name("strcat", "strncat", "wcscat", "wcsncat").l.filter(_.argument.l.size >= 2).collect {
     case c if isConcatSourceExternal(c.argument(2), m, c.lineNumber.getOrElse(Int.MinValue)) =>
       bufferBaseName(c.argument(1))
   }.flatten).toSet

import InterproceduralTaintSummary._

def interprocTaintedNames(m: Method): Set[String] =
  m.ast.isCall.filter(c => !c.name.startsWith("<operator>") || c.name == "<operator>.pointerCall").l.flatMap { call =>
    resolvedCallees(call).flatMap { callee =>
      val summary = computeSummary(callee, externalInputBufferNames(callee))
      relayedTaintAtCallSite(call, summary).flatMap {
        case e if e.id() == call.id() =>
          call.astParent match {
            case assign: Call if assign.name == "<operator>.assignment" && assign.argument.l.drop(1).headOption.exists(_.id() == call.id()) =>
              assign.argument.l.headOption.collect { case i: Identifier => i.name }
            case _ => None
          }
        case i: Identifier => Some(i.name)
        case _ => None
      }
    }
  }.toSet

def emitInterprocFindings(): Unit = discovery.remainingSinks.foreach { sinkExpr =>
  sinkExpr match {
    case i: Identifier if interprocTaintedNames(i.method).contains(i.name) =>
      val sinkLine = i.lineNumber.getOrElse(Int.MaxValue)
      val question = s"'${i.name}' is used as a printf-family format string argument at line $sinkLine - our one-hop " +
        s"interprocedural taint summary traced it to a tainted source through a single call hop (a caller's own " +
        s"argument, relayed through one function), not a full multi-hop dataflow proof. Given everything visible in " +
        s"this function, is '${i.name}' genuinely attacker-controlled here, or does this function sanitize/validate it, " +
        s"or does the relayed value actually originate from a non-attacker-controlled source? If you cannot be sure, " +
        s"answer UNSAFE."
      emitter.emitOracleGated(Medium, List(FlowStep.of(sinkExpr)), None, Map.empty,
        recordFormatAmbiguous(sinkLine, i.name, i.method, question))
    case _ => ()
  }
}
lazy val remainingAfterInterproc: List[Expression] = discovery.remainingSinks.filterNot {
  case i: Identifier => interprocTaintedNames(i.method).contains(i.name)
  case _ => false
}

def emitExistentialFindings(): Unit = remainingAfterInterproc.foreach { sinkExpr =>
  val sinkLine = sinkExpr.lineNumber.getOrElse(Int.MinValue)
  val hit = sinkExpr match {
    case i: Identifier =>
      appendTaintedBuffers.find { case (name, m, appendLine) =>
        name == i.name && m == i.method && appendLine < sinkLine
      }
    case _ => None
  }
  hit.foreach { case (name, m, appendLine) =>
    val sinkStep = FlowStep.of(sinkExpr)
    val sourceStep = sinkStep.copy(rawLine = appendLine, lineStart = appendLine, lineEnd = appendLine)
    val question = s"'$name' had tainted data appended into it at line $appendLine and is used as a printf-family format " +
      s"string argument at line $sinkLine - this is an EXISTENTIAL check (an earlier append of tainted data into this " +
      s"buffer exists somewhere in the function), not a proof that the SPECIFIC bytes reaching this use are still " +
      s"tainted (the buffer could have been reset, overwritten, or the relevant portion could be a different, untainted " +
      s"region). Given everything visible in this function, is '$name' genuinely attacker-controlled at this use? If you " +
      s"cannot be sure, answer UNSAFE."
    emitter.emitOracleGated(Medium, sourceStep, sinkStep, List(sinkStep), None, Map.empty,
      recordFormatAmbiguous(sinkLine, name, m, question))
  }
}

val globalRelayedTaintedNames: Method => Set[String] = GlobalRelay { rhsIdent =>
  val writerMethod = rhsIdent.method
  val writeLine = rhsIdent.lineNumber.getOrElse(Int.MaxValue)
  Iterator.single(rhsIdent).reachableByFlows(source).nonEmpty ||
    appendTaintedBuffers.exists { case (name, m, appendLine) => name == rhsIdent.name && m == writerMethod && appendLine < writeLine } ||
    interprocTaintedNames(writerMethod).contains(rhsIdent.name)
}

def emitGlobalRelayFindings(): Unit = remainingAfterInterproc.foreach { sinkExpr =>
  sinkExpr match {
    case i: Identifier if globalRelayedTaintedNames(i.method).contains(i.name) =>
      val sinkLine = i.lineNumber.getOrElse(Int.MaxValue)
      val question = s"'${i.name}' is used as a printf-family format string argument at line $sinkLine - it's relayed " +
        s"here as tainted via a global variable this checker tracked by matching NAME and TYPE against a write " +
        s"elsewhere in the program (not a proven points-to/alias fact), and that write was itself only resolved tainted " +
        s"through this file's own existing one-hop/existential mechanisms. Given everything visible in this function, is " +
        s"'${i.name}' genuinely attacker-controlled here? If you cannot be sure, answer UNSAFE."
      emitter.emitOracleGated(Medium, List(FlowStep.of(sinkExpr)), None, Map.empty,
        recordFormatAmbiguous(sinkLine, i.name, i.method, question))
    case _ => ()
  }
}

def isKnownExternallyTainted(name: String, m: Method): Boolean =
  externalInputBufferNames(m).contains(name) ||
    m.ast.isIdentifier.name(name).l.headOption.exists(ident => Iterator.single(ident: io.shiftleft.codepropertygraph.generated.nodes.CfgNode).reachableByFlows(externalInputSource).nonEmpty)

discovery.allFlows.foreach { p =>
  val elems = p.elements.l
  val summary = elems.headOption.collect { case param: MethodParameterIn if parameterAlwaysNonExternal(param, isKnownExternallyTainted) =>
    "source parameter traced to its call site(s): EVERY call site passes a value not " +
      "reachable from genuine external input (e.g. a hardcoded literal) - this looks like " +
      "Juliet's classic GoodSource-into-vulnerable-looking-sink idiom, not a real flaw"
  }
  val callerEvidence: List[Call] = elems.headOption match {
    case Some(param: MethodParameterIn) => callerEvidenceSteps(param)
    case _ => Nil
  }
  val displayFlow = (callerEvidence ++ elems).map(FlowStep.of)
  elems.last match {
    case idx: Identifier =>
      val sinkLine = idx.lineNumber.getOrElse(Int.MaxValue)
      val question = s"The value `${idx.name}` here reaches a printf-family function as the FORMAT STRING " +
        s"argument (an attacker-controlled format string is a real vulnerability - %n/%s specifiers can read or " +
        s"write arbitrary memory) - is this specific usage provably safe from attacker control, given everything " +
        s"visible in this function (e.g. it is always assigned a fixed/hardcoded value here, is validated before " +
        s"use, or otherwise cannot carry attacker-influenced content)?"
      emitter.emitOracleGated(Medium, FlowStep.of(elems.head), FlowStep.of(elems.last), displayFlow, summary, Map.empty, recordFormatAmbiguous(sinkLine, idx.name, idx.method, question))
    case _ => emitter.emit(Medium, FlowStep.of(elems.head), FlowStep.of(elems.last), displayFlow, summary)
  }
}
emitInterprocFindings()
emitExistentialFindings()
emitGlobalRelayFindings()

emitter.close()
LLMOracle.writeAmbiguousSites("__VISHAP_ORACLE_SITES_FILE__")
