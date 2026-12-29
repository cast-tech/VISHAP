// CWE-369: divide by zero.
import io.shiftleft.codepropertygraph.generated.nodes.{AstNode, Call, ControlStructure, Expression, Identifier, Literal, Method, MethodParameterIn}
import CheckerCommon._
import CheckerDSL._

val emitter = new Emitter("__VISHAP_OUT_FILE__")

def recordDivzeroAmbiguous(sinkExpr: Expression, contextNote: String): Option[(String, Int)] = sinkExpr match {
  case idx: Identifier =>
    val sinkLine = idx.lineNumber.getOrElse(Int.MaxValue)
    val question = s"The divisor `${idx.name}` here does not resolve to a compile-time literal, and no guard " +
      s"this checker recognizes (an explicit `== 0` early-return check, a value-range-proven bound, the `x + !x` " +
      s"self-guard idiom, or a same-&&-chain sibling check) was found - $contextNote. Is this divisor provably " +
      s"nonzero here, given everything in this function?"
    LLMOracle.recordAmbiguous(sinkLine, idx.name, idx.method, "divzero_safety", question)
    Some((idx.name, sinkLine))
  case _ => None
}

import ValueRangeQueryApi._
new ValueRangeCpgPass(cpg).createAndApply()
def hasRelationalGuardOn(e: Expression): Boolean = {
  val direct = e.ast.isIdentifier.name.l.toSet
  val copiedFrom = e.method.ast.isCall.filter(_.name == "<operator>.assignment").l.flatMap { a =>
    a.argument.l.headOption match {
      case Some(t: Identifier) if direct.contains(t.name) => a.argument.l.drop(1).flatMap(_.ast.isIdentifier.name.l)
      case _ => Nil
    }
  }.toSet
  val names = direct ++ copiedFrom
  e.method.ast.isCall.filter(c => relationalOps.contains(c.name)).l.exists(c =>
    c.argument.l.exists(a => a.ast.isIdentifier.name.l.exists(names.contains)))
}
val relationalOps = Set("<operator>.lessThan", "<operator>.lessEqualsThan", "<operator>.greaterThan", "<operator>.greaterEqualsThan")
def vraProvesNonZero(e: Expression): Boolean = hasRelationalGuardOn(e) && (e.valueRange match {
  case Range(Finite(lo), _) if lo > 0 => true
  case Range(_, Finite(hi)) if hi < 0 => true
  case _ => false
})

def literalIntValue(e: Expression): Option[Int] = e match {
  case lit: Literal =>
    scala.util.Try(lit.code.trim.stripSuffix("L").stripSuffix("U").stripSuffix("u").toInt).toOption
  case c: Call if c.name == "<operator>.subtraction" =>
    val args = c.argument.l
    if (args.size == 2) for { a <- literalIntValue(args(0)); b <- literalIntValue(args(1)) } yield a - b else None
  case c: Call if c.name == "<operator>.addition" =>
    val args = c.argument.l
    if (args.size == 2) for { a <- literalIntValue(args(0)); b <- literalIntValue(args(1)) } yield a + b else None
  case c: Call if c.name == "<operator>.multiplication" =>
    val args = c.argument.l
    if (args.size == 2) for { a <- literalIntValue(args(0)); b <- literalIntValue(args(1)) } yield a * b else None
  case c: Call if c.name == "<operator>.minus" && c.argument.l.size == 1 =>
    literalIntValue(c.argument(1)).map(v => -v)
  case _ => None
}

def isZeroLiteral(e: Expression): Boolean = e match {
  case lit: Literal => lit.code.trim == "0"
  case _             => false
}

def matchesDivisorText(e: Expression, divisorExpr: Expression): Boolean =
  e.code.trim == divisorExpr.code.trim

def findEnclosingControlStructure(node: Expression): Option[ControlStructure] = {
  var current: Expression = node
  var result: Option[ControlStructure] = None
  var keepGoing = true
  var steps = 0
  while (keepGoing && steps < 20) {
    steps += 1
    current.astParent match {
      case cs: ControlStructure =>
        result = Some(cs); keepGoing = false
      case c: Call if c.name == "<operator>.logicalOr" || c.name == "<operator>.logicalAnd" =>
        current = c
      case _ =>
        keepGoing = false
    }
  }
  result
}

def unwrapCastLocal(e: Expression): Expression = e match {
  case c: Call if c.name == "<operator>.cast" && c.argument.l.size == 2 => unwrapCastLocal(c.argument(2))
  case other => other
}
def isSelfNonZeroGuarded(divisorExpr: Expression): Boolean = unwrapCastLocal(divisorExpr) match {
  case add: Call if add.name == "<operator>.addition" && add.argument.l.size == 2 =>
    val a = unwrapCastLocal(add.argument(1))
    val b = unwrapCastLocal(add.argument(2))
    def isLogicalNotOf(notExpr: Expression, target: Expression): Boolean = notExpr match {
      case n: Call if n.name == "<operator>.logicalNot" && n.argument.l.size == 1 =>
        unwrapCastLocal(n.argument(1)).code.trim == target.code.trim
      case _ => false
    }
    isLogicalNotOf(a, b) || isLogicalNotOf(b, a)
  case _ => false
}

def isBitwiseOrWithOneGuarded(divisorExpr: Expression): Boolean = unwrapCastLocal(divisorExpr) match {
  case orCall: Call if orCall.name == "<operator>.or" && orCall.argument.l.size == 2 =>
    val a = unwrapCastLocal(orCall.argument(1))
    val b = unwrapCastLocal(orCall.argument(2))
    def isOneLiteral(e: Expression): Boolean = e match {
      case lit: Literal => lit.code.trim.toLowerCase.stripSuffix("u").stripSuffix("l").stripSuffix("u") == "1"
      case _ => false
    }
    isOneLiteral(a) || isOneLiteral(b)
  case _ => false
}

def isSizeofDivisor(divisorExpr: Expression, depth: Int = 0): Boolean = if (depth > 3) false else unwrapCastLocal(divisorExpr) match {
  case c: Call if c.name == "<operator>.sizeOf" => true
  case c: Call if c.name == "<operator>.multiplication" && c.argument.l.size == 2 =>
    val a = unwrapCastLocal(c.argument(1))
    val b = unwrapCastLocal(c.argument(2))
    def isNonzeroLiteral(e: Expression): Boolean = e match {
      case lit: Literal => lit.code.trim.toLowerCase.stripSuffix("u").stripSuffix("l").stripSuffix("u").toLongOption.exists(_ != 0)
      case _ => false
    }
    def isSizeofCall(e: Expression): Boolean = e match {
      case cc: Call => cc.name == "<operator>.sizeOf"
      case _ => false
    }
    (isSizeofCall(a) && isNonzeroLiteral(b)) || (isSizeofCall(b) && isNonzeroLiteral(a))
  case ident: Identifier =>
    val assignmentsToIdent = ident.method.ast.isCall.filter(_.name == "<operator>.assignment").l.filter { a =>
      a.argument.l.headOption.exists { case i: Identifier => i.name == ident.name; case _ => false }
    }
    assignmentsToIdent.nonEmpty && assignmentsToIdent.forall { a =>
      a.argument.l.drop(1).headOption.exists(rhs => isSizeofDivisor(rhs, depth + 1))
    }
  case _ => false
}

def findEnclosingTernary(node: AstNode): Option[Call] = {
  var current: AstNode = node
  var result: Option[Call] = None
  var keepGoing = true
  var steps = 0
  while (keepGoing && steps < 10) {
    steps += 1
    scala.util.Try(current.astParent).toOption match {
      case Some(tern: Call) if tern.name == "<operator>.conditional" && tern.argument.l.size == 3 =>
        result = Some(tern); keepGoing = false
      case Some(other: AstNode) => current = other
      case _ => keepGoing = false
    }
  }
  result
}

def isTernarySelfGuarded(divisorExpr: Expression): Boolean =
  findEnclosingTernary(divisorExpr).exists { tern =>
    val cond = tern.argument(1)
    val trueBranch = tern.argument(2)
    val divisorInTrueBranch = trueBranch.ast.id.contains(divisorExpr.id())
    val condIsSelfTruthy = cond.code.trim == divisorExpr.code.trim || (cond match {
      case neq: Call if neq.name == "<operator>.notEquals" && neq.argument.l.size == 2 =>
        (neq.argument(1).code.trim == divisorExpr.code.trim && isZeroLiteral(neq.argument(2))) ||
          (neq.argument(2).code.trim == divisorExpr.code.trim && isZeroLiteral(neq.argument(1)))
      case _ => false
    })
    divisorInTrueBranch && condIsSelfTruthy
  }

def isTernaryOfNonzeroConstants(divisorExpr: Expression): Boolean = unwrapCastLocal(divisorExpr) match {
  case tern: Call if tern.name == "<operator>.conditional" && tern.argument.l.size == 3 =>
    literalIntValue(tern.argument(2)).exists(_ != 0) && literalIntValue(tern.argument(3)).exists(_ != 0)
  case _ => false
}

def isGuardedCompoundDivisor(divisorExpr: Expression): Boolean = unwrapCastLocal(divisorExpr) match {
  case divCall: Call if divCall.name == "<operator>.division" && divCall.argument.l.size == 2 =>
    val a = divCall.argument(1)
    literalIntValue(divCall.argument(2)).filter(_ > 0).exists { b =>
      val aCode = a.code.trim
      val guards = a.method.ast.isCall.filter(_.name == "<operator>.greaterThan").l.filter { gt =>
        val args = gt.argument.l
        args.size == 2 && args(0).code.trim == aCode && literalIntValue(args(1)).isDefined
      }
      guards.exists { gt =>
        val k = literalIntValue(gt.argument.l(1)).get
        k >= b - 1 && findEnclosingControlStructure(gt).exists { cs =>
          val trueIds = cs.whenTrue.ast.id.toSet
          trueIds.contains(divisorExpr.id()) &&
            cs.condition.headOption.exists(_.dominates.l.exists(_.id() == divisorExpr.id()))
        }
      }
    }
  case _ => false
}

def isUnexpandedMacroConstantDivisor(e: Expression): Boolean = unwrapCastLocal(e) match {
  case i: Identifier => i.code.startsWith("<unknown>") && i.name.matches("[A-Z][A-Z0-9_]{2,}")
  case _ => false
}
def nonzeroIntLiteral(e: Expression): Boolean = unwrapCastLocal(e) match {
  case l: Literal => scala.util.Try(BigInt(l.code.trim.replaceAll("(?i)[ul]+$", ""))).toOption.exists(_ != 0)
  case _ => false
}
def isNonzeroLiteralProduct(e: Expression): Boolean = unwrapCastLocal(e) match {
  case c: Call if c.name == "<operator>.multiplication" =>
    c.argument.l.size == 2 && c.argument.l.forall(a => nonzeroIntLiteral(a) || isNonzeroLiteralProduct(a))
  case c: Call if c.name == "<operator>.bracketedPrimary" => c.argument.l.headOption.exists(isNonzeroLiteralProduct)
  case _ => false
}

def isZeroGuarded(divisorExpr: Expression): Boolean =
  isZeroGuardedStructural(divisorExpr) || vraProvesNonZero(divisorExpr) || isSelfNonZeroGuarded(divisorExpr) ||
  isTernarySelfGuarded(divisorExpr) || isTernaryOfNonzeroConstants(divisorExpr) || isGuardedCompoundDivisor(divisorExpr) ||
    isBitwiseOrWithOneGuarded(divisorExpr) || isSizeofDivisor(divisorExpr) ||
    isUnexpandedMacroConstantDivisor(divisorExpr) || isNonzeroLiteralProduct(divisorExpr)

def isZeroGuardedStructural(divisorExpr: Expression): Boolean = {
    val zeroChecks = divisorExpr.method.ast.isCall.filter(_.name == "<operator>.equals").l.filter { eq =>
      val args = eq.argument.l
      args.size == 2 &&
        ((matchesDivisorText(args(0), divisorExpr) && isZeroLiteral(args(1))) ||
          (matchesDivisorText(args(1), divisorExpr) && isZeroLiteral(args(0))))
    }
    val guardedByEarlyReturn = zeroChecks.exists { eq =>
      findEnclosingControlStructure(eq).exists { cs =>
        val trueIds = cs.whenTrue.ast.id.toSet
        !trueIds.contains(divisorExpr.id()) &&
          cs.whenTrue.ast.isReturn.nonEmpty &&
          cs.condition.headOption.exists(_.dominates.l.exists(_.id() == divisorExpr.id()))
      }
    }
    lazy val guardedByNonZeroBranch = {
      val nonZeroChecks = divisorExpr.method.ast.isCall.filter(_.name == "<operator>.notEquals").l.filter { neq =>
        val args = neq.argument.l
        args.size == 2 &&
          ((matchesDivisorText(args(0), divisorExpr) && isZeroLiteral(args(1))) ||
            (matchesDivisorText(args(1), divisorExpr) && isZeroLiteral(args(0))))
      }
      nonZeroChecks.exists { neq =>
        findEnclosingControlStructure(neq).exists { cs =>
          val trueIds = cs.whenTrue.ast.id.toSet
          trueIds.contains(divisorExpr.id()) &&
            cs.condition.headOption.exists(_.dominates.l.exists(_.id() == divisorExpr.id()))
        }
      }
    }
    lazy val guardedBySameChainSibling = {
      def flattenAndConjuncts(e: AstNode): List[Call] = e match {
        case and: Call if and.name == "<operator>.logicalAnd" => and.argument.l.flatMap(flattenAndConjuncts)
        case c: Call => List(c)
        case _ => Nil
      }
      def leftEvaluatedSiblingComparisons(startNode: AstNode): List[Call] = {
        var acc: List[Call] = Nil
        var current: AstNode = startNode
        var steps = 0
        var keepGoing = true
        while (keepGoing && steps < 20) {
          steps += 1
          current.astParent match {
            case and: Call if and.name == "<operator>.logicalAnd" =>
              val args = and.argument.l
              if (args.lift(1).exists(_.id() == current.id()))
                acc = acc ++ args.headOption.toList.flatMap(flattenAndConjuncts)
              current = and
            case other: AstNode if other.isInstanceOf[Call] || other.isInstanceOf[Expression] =>
              current = other
            case _ => keepGoing = false
          }
        }
        acc
      }
      leftEvaluatedSiblingComparisons(divisorExpr).exists { c =>
        c.argument.l match {
          case List(a, b) =>
            (c.name == "<operator>.greaterThan" && matchesDivisorText(a, divisorExpr) && isZeroLiteral(b)) ||
            (c.name == "<operator>.notEquals" &&
              ((matchesDivisorText(a, divisorExpr) && isZeroLiteral(b)) || (matchesDivisorText(b, divisorExpr) && isZeroLiteral(a))))
          case _ => false
        }
      }
    }
    guardedByEarlyReturn || guardedByNonZeroBranch || guardedBySameChainSibling
}

def sink = cpg.call.name("<operator>.division", "<operator>.modulo").argument(2).filterNot(isZeroGuarded)
lazy val sinkMaterialized: List[Expression] = sink.l

def valueSummary(divOpt: Option[Int]): String =
  divOpt.map(v => s"divisor resolved to $v").getOrElse("divisor could not be resolved to a compile-time constant")

case class Classified(flow: Option[io.joern.dataflowengineoss.language.Path], confidence: String, summary: String, fallback: Option[Expression], oracleKey: Option[(String, Int)] = None)

import PointsToQueryApi._
new PointsToCpgPass(cpg).createAndApply()

def relaySource = if (useWideOpenSources) cpg.method.parameter ++ externalInputSource else externalInputSource
val discovery = TaintPipeline(adaptiveSource, sinkMaterialized)
  .relay(SameFunctionAlias, (rhs: Expression) => Iterator.single(rhs).reachableByFlows(relaySource).nonEmpty)
  .relay(CrossFunctionAddressOf, (x: Expression) => Iterator.single(x: CfgNode).reachableByFlows(relaySource).nonEmpty)
  .discover()

lazy val taintedClassified: List[Classified] = discovery.allFlows.flatMap { f =>
  f.elements.lastOption match {
    case Some(sinkExpr: Expression) =>
      literalIntValue(sinkExpr) match {
        case Some(0) => Some(Classified(Some(f), "high", valueSummary(Some(0)), None))
        case Some(_) => None
        case None =>
          val key = recordDivzeroAmbiguous(sinkExpr, "a real taint flow reaches it with no recognized guard")
          Some(Classified(Some(f), "medium", valueSummary(None), None, key))
      }
    case _ => Some(Classified(Some(f), "medium", valueSummary(None), None))
  }
}

def lastAssignmentBefore(m: Method, varName: String, beforeLine: Int): Option[Expression] =
  m.ast.isCall.filter(_.name == "<operator>.assignment").l
    .filter(_.argument.l.headOption.exists { case i: Identifier => i.name == varName; case _ => false })
    .filter(_.lineNumber.getOrElse(Int.MaxValue) < beforeLine)
    .sortBy(_.lineNumber.getOrElse(Int.MaxValue))
    .lastOption
    .flatMap(_.argument.l.drop(1).headOption)

lazy val globalLiteralWrites: Map[(String, String), Int] = cpg.call.filter(_.name == "<operator>.assignment").l.flatMap { a =>
  val lhsGlobalOpt = a.argument.l.headOption.collect { case i: Identifier if i.code.startsWith("<global> ") => i }
  val rhsIdentOpt = a.argument.l.drop(1).headOption.collect { case i: Identifier => i }
  (lhsGlobalOpt, rhsIdentOpt) match {
    case (Some(g), Some(rhsIdent)) =>
      lastAssignmentBefore(a.method, rhsIdent.name, a.lineNumber.getOrElse(Int.MaxValue))
        .flatMap(literalIntValue)
        .map(v => ((g.name, g.typeFullName), v))
    case _ => None
  }
}.toMap

def globalRelayedLiteralValue(sinkExpr: Expression): Option[Int] = sinkExpr match {
  case i: Identifier =>
    lastAssignmentBefore(i.method, i.name, i.lineNumber.getOrElse(Int.MinValue)).flatMap {
      case gi: Identifier if gi.code.startsWith("<global> ") => globalLiteralWrites.get((gi.name, gi.typeFullName))
      case _ => None
    }
  case _ => None
}

def isParamRootedElementChain(e: Expression): Boolean = {
  def root(x: Expression, sawIndex: Boolean): Option[(Identifier, Boolean)] = x match {
    case i: Identifier => Some((i, sawIndex))
    case c: Call if c.name == "<operator>.indirectIndexAccess" => c.argument.l.headOption.flatMap(a => root(a, true))
    case c: Call if c.name == "<operator>.indirectFieldAccess" || c.name == "<operator>.fieldAccess" =>
      c.argument.l.headOption.flatMap(a => root(a, sawIndex))
    case _ => None
  }
  root(e, false).exists { case (i, sawIndex) => sawIndex && i.method.parameter.name(i.name).nonEmpty }
}

lazy val untaintedClassified: List[Classified] = discovery.remainingSinks.collect {
  case sinkExpr: Expression if literalIntValue(sinkExpr).contains(0) =>
    Classified(None, "high", valueSummary(Some(0)), Some(sinkExpr))
  case sinkExpr: Expression if literalIntValue(sinkExpr).isEmpty &&
      (sinkExpr match { case i: Identifier => touchesExternalInputSource(i.name, i.method, i.lineNumber.getOrElse(Int.MaxValue)); case _ => false }) =>
    val key = recordDivzeroAmbiguous(sinkExpr, "it traces to an external-input call")
    Classified(None, "medium", valueSummary(None) + " (divisor traces to an external-input call)", Some(sinkExpr), key)
  case sinkExpr: Expression if literalIntValue(sinkExpr).isEmpty && isParamRootedElementChain(sinkExpr) =>
    val key = recordDivzeroAmbiguous(sinkExpr, "it is an element/field of a parameter-derived pointer, treated as externally influenced")
    Classified(None, "medium", valueSummary(None) + " (divisor is an element/field of a parameter-derived pointer)", Some(sinkExpr), key)
  case sinkExpr: Expression if literalIntValue(sinkExpr).isEmpty &&
      globalRelayedLiteralValue(sinkExpr).contains(0) =>
    Classified(None, "high", valueSummary(Some(0)) + " (relayed via a global variable set to 0 in a different function)", Some(sinkExpr))
}

val classified = taintedClassified ++ untaintedClassified

classified.foreach { case Classified(flowOpt, confidence, summary, fallback, oracleKey) =>
  val elems: List[Expression] = flowOpt match {
    case Some(f) => f.elements.l.collect { case e: Expression => e }
    case None => fallback.toList
  }
  val conf = if (confidence == "high") High else Medium
  val callerEvidence: List[Call] = flowOpt.flatMap(_.elements.l.headOption) match {
    case Some(param: MethodParameterIn) => callerEvidenceSteps(param)
    case _ => Nil
  }
  val displayFlow = callerEvidence.map(FlowStep.of) ++ elems.map(FlowStep.of)
  (oracleKey, callerEvidence.isEmpty) match {
    case (Some(key), true) => emitter.emitOracleGated(conf, elems.map(FlowStep.of), Some(summary), Map.empty, key)
    case (Some(key), false) => emitter.emitOracleGated(conf, FlowStep.of(elems.head), FlowStep.of(elems.last), displayFlow, Some(summary), Map.empty, key)
    case (None, true) => emitter.emit(conf, elems.map(FlowStep.of), Some(summary))
    case (None, false) => emitter.emit(conf, FlowStep.of(elems.head), FlowStep.of(elems.last), displayFlow, Some(summary))
  }
}

emitter.close()
LLMOracle.writeAmbiguousSites("__VISHAP_ORACLE_SITES_FILE__")
