import io.shiftleft.codepropertygraph.generated.nodes.{Call, Expression, Identifier, Method, MethodParameterIn}
import CheckerCommon._
import CheckerDSL._

val execFamilyFalseSubstrings = Set("execute", "cloexec", "pcre_exec", "pcre16_exec", "pcre32_exec")
val strictExecShape = "(?<![a-z])w?exec(l|le|lp|lpe|v|ve|vp|vpe)(?![a-z])".r
def isStrictExecFamilyName(n: String): Boolean = {
  val ln = n.toLowerCase
  if (execFamilyFalseSubstrings.exists(ln.contains)) false
  else ln == "system" || ln == "popen" || ln.contains("spawn") || strictExecShape.findFirstIn(ln).nonEmpty
}
lazy val execPrimitiveCallerNames: Set[String] =
  cpg.call.filter(c => isStrictExecFamilyName(c.name)).method.name.toSet
def isExecFamilyName(n: String): Boolean = {
  val ln = n.toLowerCase
  isStrictExecFamilyName(n) ||
    (ln.contains("exec") && !execFamilyFalseSubstrings.exists(ln.contains) && execPrimitiveCallerNames.contains(n))
}

lazy val sourceMaterialized: List[io.shiftleft.codepropertygraph.generated.nodes.CfgNode] = (cpg.method.parameter ++ externalInputSource).l
def source: Iterator[io.shiftleft.codepropertygraph.generated.nodes.CfgNode] = sourceMaterialized.iterator
def sink = cpg.call.filter(c => isExecFamilyName(c.name)).argument
lazy val sinkMaterialized: List[Expression] = sink.l

import PointsToQueryApi._
new PointsToCpgPass(cpg).createAndApply()

val discovery = TaintPipeline(_ => source, sinkMaterialized).relay(SameFunctionAlias).discover()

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
  m.ast.isCall.filterNot(c => c.name.startsWith("<operator>") || isExecFamilyName(c.name)).l.flatMap { call =>
    call.callee.l.flatMap { callee =>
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

def arrayInitContainsBuffer(identName: String, m: Method, bufferNames: Set[String]): Boolean =
  m.ast.isCall.name("<operator>.assignment").l
    .filter(_.argument.l.headOption.exists { case i: Identifier => i.name == identName; case _ => false })
    .sortBy(_.lineNumber.getOrElse(Int.MaxValue))
    .lastOption
    .flatMap(_.argument.l.drop(1).headOption)
    .collect { case arr: Call if arr.name == "<operator>.arrayInitializer" => arr }
    .exists(_.argument.l.exists {
      case i: Identifier => bufferNames.contains(i.name)
      case c: Call => MacroIdentifierAliases.valueOf(c.name).exists(bufferNames.contains)
      case _ => false
    })

lazy val taintedGlobalWrites: Set[(String, String)] = cpg.call.name("<operator>.assignment").l.flatMap { a =>
  val lhsGlobalOpt = a.argument.l.headOption.collect { case i: Identifier if i.code.startsWith("<global> ") => i }
  val rhsIdentOpt = a.argument.l.drop(1).headOption.collect { case i: Identifier => i }
  (lhsGlobalOpt, rhsIdentOpt) match {
    case (Some(g), Some(rhsIdent)) =>
      val writerMethod = a.method
      val writerBufferNames = externalInputBufferNames(writerMethod) ++ interprocTaintedNames(writerMethod)
      val isTainted = writerBufferNames.contains(rhsIdent.name) ||
        Iterator.single(rhsIdent: Expression).reachableByFlows(source).nonEmpty
      if (isTainted) Some((g.name, g.typeFullName)) else None
    case _ => None
  }
}.toSet

def globalRelayedBufferNames(m: Method): Set[String] =
  m.ast.isCall.name("<operator>.assignment").l.flatMap { a =>
    a.argument.l.drop(1).headOption.collect {
      case i: Identifier if i.code.startsWith("<global> ") && taintedGlobalWrites.contains((i.name, i.typeFullName)) =>
        a.argument.l.headOption.collect { case li: Identifier => li.name }
    }.flatten
  }.toSet

val emitter = new Emitter("__VISHAP_OUT_FILE__")
def recordCommandAmbiguous(sinkLine: Int, identName: String, m: Method, question: String): (String, Int) = {
  LLMOracle.recordAmbiguous(sinkLine, identName, m, "command_injection_safety", question)
  (identName, sinkLine)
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
      val question = s"The value `${idx.name}` here reaches a command-execution-family function (exec/system/" +
        s"popen-family) as part of the command being run (attacker-controlled command content is a real " +
        s"vulnerability - arbitrary command execution) - is this specific usage provably safe from attacker " +
        s"control, given everything visible in this function?"
      emitter.emitOracleGated(Medium, FlowStep.of(elems.head), FlowStep.of(elems.last), displayFlow, summary, Map.empty, recordCommandAmbiguous(sinkLine, idx.name, idx.method, question))
    case _ => emitter.emit(Medium, FlowStep.of(elems.head), FlowStep.of(elems.last), displayFlow, summary)
  }
}

discovery.remainingSinks.foreach { sinkExpr =>
  val m = sinkExpr.method
  val bufferNames = externalInputBufferNames(m) ++ interprocTaintedNames(m) ++ globalRelayedBufferNames(m)
  val tainted = sinkExpr match {
    case i: Identifier => bufferNames.contains(i.name) || arrayInitContainsBuffer(i.name, m, bufferNames)
    case c: Call => MacroIdentifierAliases.valueOf(c.name).exists(bufferNames.contains)
    case _ => false
  }
  if (tainted) {
    sinkExpr match {
      case i: Identifier =>
        val sinkLine = i.lineNumber.getOrElse(Int.MaxValue)
        val question = s"The value `${i.name}` here reaches a command-execution-family function as part of the " +
          s"command being run, traced via this checker's own buffer-name taint tracking - is this specific " +
          s"usage provably safe from attacker control, given everything visible in this function?"
        emitter.emitOracleGated(Medium, List(FlowStep.of(sinkExpr)), None, Map.empty, recordCommandAmbiguous(sinkLine, i.name, i.method, question))
      case _ => emitter.emit(Medium, List(FlowStep.of(sinkExpr)))
    }
  }
}

def execWrapperMethod(m: Method): Boolean =
  m.ast.isCall.l.exists(c => isExecFamilyName(c.name) && c.argument.l.exists {
    case i: Identifier => m.parameter.name.l.contains(i.name)
    case _ => false
  })

val commandFormatCalls = Set("snprintf", "sprintf", "_snprintf", "_sprintf", "vsnprintf", "strcat", "strncat", "strcpy")

cpg.call.l.filter(b => commandFormatCalls.contains(b.name)).foreach { b =>
  b.argument.l.find(_.argumentIndex == 1).collect { case d: Identifier => d.name }.foreach { destName =>
    val dataVars = b.argument.l.drop(1).collect { case i: Identifier if i.name != destName => i }
    val fedToWrapper = b.method.ast.isCall.l.exists { w =>
      w.argument.l.exists { case i: Identifier => i.name == destName; case _ => false } &&
        (resolvedCallees(w) ++ resolvedVirtualCallee(w)).exists(execWrapperMethod)
    }
    if (dataVars.nonEmpty && fedToWrapper) {
      val sinkLine = b.lineNumber.getOrElse(Int.MaxValue)
      val question = s"'${b.code}' splices a variable into a command-string buffer ('$destName') that is then " +
        s"passed to a wrapper whose body reaches a command-execution-family call through its own parameter - is " +
        s"this specific construction provably safe from attacker control, given everything in this function?"
      emitter.emitOracleGated(Medium, List(FlowStep.of(b)), None, Map.empty, recordCommandAmbiguous(sinkLine, destName, b.method, question))
    }
  }
}

emitter.close()
LLMOracle.writeAmbiguousSites("__VISHAP_ORACLE_SITES_FILE__")
