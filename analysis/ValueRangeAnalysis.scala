package io.joern.vishap.vra

import flatgraph.DiffGraphBuilder
import io.shiftleft.codepropertygraph.generated.Cpg
import io.shiftleft.codepropertygraph.generated.nodes.{
  Call, CfgNode, ControlStructure, Expression, Identifier, Literal, Method
}
import io.shiftleft.passes.ForkJoinParallelCpgPass
import io.shiftleft.semanticcpg.language._

import scala.collection.mutable

sealed trait Bound extends Ordered[Bound] {
  def +(other: Bound): Bound
  def *(other: Bound): Bound
  def unary_- : Bound

  def compare(that: Bound): Int = (this, that) match {
    case (NegInf, NegInf) | (PosInf, PosInf) => 0
    case (NegInf, _)                         => -1
    case (_, NegInf)                         => 1
    case (PosInf, _)                         => 1
    case (_, PosInf)                         => -1
    case (Finite(a), Finite(b))              => a.compareTo(b)
  }
}

case object NegInf extends Bound {
  def +(other: Bound): Bound = other match {
    case PosInf => NegInf
    case _      => NegInf
  }
  def *(other: Bound): Bound = other match {
    case Finite(0)          => Finite(0)
    case Finite(w) if w > 0 => NegInf
    case Finite(w) if w < 0 => PosInf
    case PosInf              => NegInf
    case NegInf              => PosInf
  }
  def unary_- : Bound = PosInf
}

case object PosInf extends Bound {
  def +(other: Bound): Bound = other match {
    case NegInf => PosInf
    case _      => PosInf
  }
  def *(other: Bound): Bound = other match {
    case Finite(0)          => Finite(0)
    case Finite(w) if w > 0 => PosInf
    case Finite(w) if w < 0 => NegInf
    case PosInf              => PosInf
    case NegInf              => NegInf
  }
  def unary_- : Bound = NegInf
}

final case class Finite(v: Long) extends Bound {
  def +(other: Bound): Bound = other match {
    case NegInf => NegInf
    case PosInf => PosInf
    case Finite(w) =>
      val sum = BigInt(v) + BigInt(w)
      if (sum > Long.MaxValue) PosInf
      else if (sum < Long.MinValue) NegInf
      else Finite(sum.toLong)
  }
  def *(other: Bound): Bound = other match {
    case NegInf => NegInf.*(this)
    case PosInf => PosInf.*(this)
    case Finite(w) =>
      val prod = BigInt(v) * BigInt(w)
      if (prod > Long.MaxValue) PosInf
      else if (prod < Long.MinValue) NegInf
      else Finite(prod.toLong)
  }
  def unary_- : Bound = if (v == Long.MinValue) PosInf else Finite(-v)
}

object Bound {
  def min(a: Bound, b: Bound): Bound = if (a <= b) a else b
  def max(a: Bound, b: Bound): Bound = if (a >= b) a else b
}

sealed trait Interval {
  def join(other: Interval): Interval
  def meet(other: Interval): Interval
  def widen(newer: Interval): Interval
  def +(other: Interval): Interval
  def -(other: Interval): Interval
  def *(other: Interval): Interval
  def isBottom: Boolean
}

case object Bottom extends Interval {
  def join(other: Interval): Interval = other
  def meet(other: Interval): Interval = Bottom
  def widen(newer: Interval): Interval = newer
  def +(other: Interval): Interval = Bottom
  def -(other: Interval): Interval = Bottom
  def *(other: Interval): Interval = Bottom
  def isBottom: Boolean = true
}

final case class Range(lo: Bound, hi: Bound) extends Interval {
  def isBottom: Boolean = false

  def join(other: Interval): Interval = other match {
    case Bottom           => this
    case Range(oLo, oHi)  => Interval.range(Bound.min(lo, oLo), Bound.max(hi, oHi))
  }

  def meet(other: Interval): Interval = other match {
    case Bottom          => Bottom
    case Range(oLo, oHi) => Interval.range(Bound.max(lo, oLo), Bound.min(hi, oHi))
  }

  def widen(newer: Interval): Interval = newer match {
    case Bottom => this
    case Range(newLo, newHi) =>
      val widenedLo = if (newLo < lo) NegInf else lo
      val widenedHi = if (newHi > hi) PosInf else hi
      Interval.range(widenedLo, widenedHi)
  }

  def +(other: Interval): Interval = other match {
    case Bottom          => Bottom
    case Range(oLo, oHi) => Interval.range(lo + oLo, hi + oHi)
  }

  def -(other: Interval): Interval = other match {
    case Bottom          => Bottom
    case Range(oLo, oHi) => Interval.range(lo + (-oHi), hi + (-oLo))
  }

  def *(other: Interval): Interval = other match {
    case Bottom => Bottom
    case Range(oLo, oHi) =>
      val corners = List(lo * oLo, lo * oHi, hi * oLo, hi * oHi)
      Interval.range(corners.reduce(Bound.min), corners.reduce(Bound.max))
  }
}

object Interval {
  val Top: Interval = Range(NegInf, PosInf)

  def point(v: Long): Interval = Range(Finite(v), Finite(v))

  def range(lo: Bound, hi: Bound): Interval = if (lo > hi) Bottom else Range(lo, hi)
}

object IntraproceduralVRA {
  private val referenceWrittenArgsMemo: scala.collection.mutable.Map[Long, Set[Int]] = scala.collection.mutable.Map.empty
  def referenceWrittenArgIndices(call: Call): Set[Int] = referenceWrittenArgsMemo.getOrElseUpdate(call.id(), {
    val callees = scala.util.Try(call.callee.l).getOrElse(Nil)
    if (callees.isEmpty) Set.empty
    else callees.flatMap(_.parameter.l.filter(p => p.typeFullName.trim.endsWith("&") && !p.typeFullName.trim.startsWith("const")).map(_.index)).toSet
  })

  type VarState = Map[String, Interval]

  private def stateOrTop(state: VarState, name: String): Interval = state.getOrElse(name, Interval.Top)

  var macroConstantResolver: String => Option[Long] = _ => None

  private def joinStates(a: VarState, b: VarState): VarState =
    (a.keySet ++ b.keySet).map(k => k -> stateOrTop(a, k).join(stateOrTop(b, k))).toMap

  private val castTypeRanges: Map[String, (Long, Long)] = Map(
    "char" -> (-128L, 127L), "signedchar" -> (-128L, 127L),
    "short" -> (-32768L, 32767L), "shortint" -> (-32768L, 32767L),
    "int" -> (-2147483648L, 2147483647L),
    "long" -> (Long.MinValue, Long.MaxValue),
    "longlong" -> (Long.MinValue, Long.MaxValue),
    "int64_t" -> (Long.MinValue, Long.MaxValue),
    "unsignedchar" -> (0L, 255L),
    "unsignedshort" -> (0L, 65535L), "unsignedshortint" -> (0L, 65535L),
    "unsignedint" -> (0L, 4294967295L), "unsigned" -> (0L, 4294967295L),
    "uint32_t" -> (0L, 4294967295L),
    "uint16_t" -> (0L, 65535L),
    "uint8_t" -> (0L, 255L)
  )

  private val narrowByteTypeRanges: Map[String, (Long, Long)] = Map(
    "char" -> (-128L, 127L), "signedchar" -> (-128L, 127L),
    "unsignedchar" -> (0L, 255L),
    "int8_t" -> (-128L, 127L), "uint8_t" -> (0L, 255L)
  )

  def castInterval(inner: Interval, typeFullName: String): Interval = inner match {
    case Bottom => Bottom
    case Range(lo, hi) =>
      castTypeRanges.get(typeFullName.replaceAll("\\s+", "").toLowerCase) match {
        case None => Interval.Top
        case Some((tMin, tMax)) =>
          val fitsEntirely = (lo, hi) match {
            case (Finite(l), Finite(h)) => l >= tMin && h <= tMax
            case _                      => false
          }
          if (fitsEntirely) inner else Interval.range(Finite(tMin), Finite(tMax))
      }
  }

  def moduloInterval(xInterval: Interval, nInterval: Interval): Interval = (xInterval, nInterval) match {
    case (Bottom, _) | (_, Bottom) => Bottom
    case (xRange: Range, Range(Finite(n), Finite(n2))) if n == n2 && n > 0 =>
      val nonNegativeX = xRange.lo match { case Finite(l) => l >= 0; case _ => false }
      if (nonNegativeX) Interval.range(Finite(0), Finite(n - 1))
      else Interval.range(Finite(-(n - 1)), Finite(n - 1))
    case _ => Interval.Top
  }

  def evalExpr(expr: Expression, state: VarState): Interval = expr match {
    case lit: Literal =>
      scala.util.Try(lit.code.trim.stripSuffix("L").stripSuffix("U").stripSuffix("u").stripSuffix("l").toLong)
        .map(Interval.point)
        .getOrElse(Interval.Top)

    case ident: Identifier =>
      macroConstantResolver(ident.name).map(Interval.point).getOrElse(stateOrTop(state, ident.name))

    case call: Call if call.name == "<operator>.addition" && call.argument.size == 2 =>
      evalExpr(call.argument(1).asInstanceOf[Expression], state) +
        evalExpr(call.argument(2).asInstanceOf[Expression], state)

    case call: Call if call.name == "<operator>.subtraction" && call.argument.size == 2 =>
      evalExpr(call.argument(1).asInstanceOf[Expression], state) -
        evalExpr(call.argument(2).asInstanceOf[Expression], state)

    case call: Call if call.name == "<operator>.minus" && call.argument.size == 1 =>
      Interval.point(0) - evalExpr(call.argument(1).asInstanceOf[Expression], state)

    case call: Call if call.name == "<operator>.multiplication" && call.argument.size == 2 =>
      evalExpr(call.argument(1).asInstanceOf[Expression], state) *
        evalExpr(call.argument(2).asInstanceOf[Expression], state)

    case call: Call if call.name == "<operator>.cast" && call.argument.size == 2 =>
      castInterval(evalExpr(call.argument(2).asInstanceOf[Expression], state), call.typeFullName)

    case call: Call if call.name == "<operator>.modulo" && call.argument.size == 2 =>
      moduloInterval(
        evalExpr(call.argument(1).asInstanceOf[Expression], state),
        evalExpr(call.argument(2).asInstanceOf[Expression], state)
      )

    case call: Call if call.name == "<operator>.and" && call.argument.size == 2 =>
      val lhs = call.argument(1).asInstanceOf[Expression]
      val rhs = call.argument(2).asInstanceOf[Expression]
      val maskOpt = (evalExpr(rhs, state), evalExpr(lhs, state)) match {
        case (Range(Finite(lo), Finite(hi)), _) if lo == hi && lo >= 0 => Some(lo)
        case (_, Range(Finite(lo), Finite(hi))) if lo == hi && lo >= 0 => Some(lo)
        case _ => None
      }
      maskOpt.map(n => Interval.range(Finite(0L), Finite(n))).getOrElse(Interval.Top)

    case c: Call
        if (c.name == "<operator>.indirectIndexAccess" && c.argument.size == 2) ||
          (c.name == "<operator>.indirection" && c.argument.size == 1) =>
      val baseTypeOpt = c.argument(1) match {
        case i: Identifier => Some(i.typeFullName)
        case _              => None
      }
      baseTypeOpt
        .map(_.replaceAll("\\[[0-9]*\\]", "").replace("*", "").trim.toLowerCase)
        .flatMap(narrowByteTypeRanges.get) match {
        case Some((tMin, tMax)) => Interval.range(Finite(tMin), Finite(tMax))
        case None                => Interval.Top
      }

    case _ => Interval.Top
  }

  def transfer(node: CfgNode, inState: VarState): VarState = node match {
    case call: Call if call.name == "<operator>.assignment" && call.argument.size == 2 =>
      call.argument(1) match {
        case target: Identifier =>
          val rhs = evalExpr(call.argument(2).asInstanceOf[Expression], inState)
          inState.updated(target.name, rhs)
        case _ =>
          inState
      }

    case call: Call if !call.name.startsWith("<operator>") && call.argument.l.exists {
          case a: Call => a.name == "<operator>.addressOf"
          case _: Identifier => true
          case _ => false
        } =>
      val refIndices = referenceWrittenArgIndices(call)
      call.argument.l.foldLeft(inState) {
        case (st, a: Call) if a.name == "<operator>.addressOf" =>
          a.argument.l.headOption match {
            case Some(i: Identifier) => st.updated(i.name, Interval.Top)
            case _ => st
          }
        case (st, i: Identifier) if refIndices.contains(i.argumentIndex) => st.updated(i.name, Interval.Top)
        case (st, _) => st
      }

    case call: Call if call.name == "<operator>.assignmentPlus" && call.argument.size == 2 =>
      call.argument(1) match {
        case target: Identifier =>
          val delta = evalExpr(call.argument(2).asInstanceOf[Expression], inState)
          inState.updated(target.name, stateOrTop(inState, target.name) + delta)
        case _ => inState
      }

    case call: Call if call.name == "<operator>.assignmentMinus" && call.argument.size == 2 =>
      call.argument(1) match {
        case target: Identifier =>
          val delta = evalExpr(call.argument(2).asInstanceOf[Expression], inState)
          inState.updated(target.name, stateOrTop(inState, target.name) - delta)
        case _ => inState
      }

    case call: Call
        if (call.name == "<operator>.preIncrement" || call.name == "<operator>.postIncrement") && call.argument.size == 1 =>
      call.argument(1) match {
        case target: Identifier =>
          inState.updated(target.name, stateOrTop(inState, target.name) + Interval.point(1))
        case _ => inState
      }

    case call: Call
        if (call.name == "<operator>.preDecrement" || call.name == "<operator>.postDecrement") && call.argument.size == 1 =>
      call.argument(1) match {
        case target: Identifier =>
          inState.updated(target.name, stateOrTop(inState, target.name) - Interval.point(1))
        case _ => inState
      }

    case _ => inState
  }

  def isSupportedBranchCondition(node: CfgNode): Boolean = node match {
    case call: Call
        if Set("<operator>.lessThan", "<operator>.greaterThan", "<operator>.lessEqualsThan", "<operator>.greaterEqualsThan")
          .contains(call.name) =>
      call.astParent.isInstanceOf[ControlStructure]
    case call: Call
        if (call.name == "<operator>.logicalAnd" || call.name == "<operator>.logicalOr") && call.argument.size == 2 =>
      call.astParent.isInstanceOf[ControlStructure]
    case _ => false
  }

  def branchTakenFor(cond: Call, successor: CfgNode): Option[Boolean] = cond.astParent match {
    case ifStmt: ControlStructure =>
      val trueIds  = ifStmt.whenTrue.ast.id.toSet
      val falseIds = ifStmt.whenFalse.ast.id.toSet
      if (trueIds.contains(successor.id())) Some(true)
      else if (falseIds.contains(successor.id())) Some(false)
      else if (ifStmt.controlStructureType == "IF" &&
          (ifStmt.whenTrue.ast.isCall.nonEmpty || ifStmt.whenTrue.ast.isReturn.nonEmpty ||
            ifStmt.whenTrue.ast.isControlStructure.nonEmpty || ifStmt.whenTrue.ast.isIdentifier.nonEmpty ||
            ifStmt.whenTrue.ast.isLiteral.nonEmpty)) Some(false)
      else None
    case _ => None
  }

  private def meetIfIdentifier(s: VarState, e: Expression, bound: Interval): VarState = e match {
    case i: Identifier => s.updated(i.name, stateOrTop(s, i.name).meet(bound))
    case _              => s
  }

  def narrowLessThan(cond: Call, state: VarState, branchTaken: Boolean): VarState = {
    if (cond.argument.size != 2) return state
    val lhs = cond.argument(1).asInstanceOf[Expression]
    val rhs = cond.argument(2).asInstanceOf[Expression]

    (evalExpr(lhs, state), evalExpr(rhs, state)) match {
      case (Range(lLo, _), Range(_, rHi)) =>
        var s = state
        if (branchTaken) {
          s = meetIfIdentifier(s, lhs, Range(NegInf, rHi + Finite(-1)))
          s = meetIfIdentifier(s, rhs, Range(lLo + Finite(1), PosInf))
        } else {
          val rhsLo = evalExpr(rhs, state).asInstanceOf[Range].lo
          val lhsHi = evalExpr(lhs, state).asInstanceOf[Range].hi
          s = meetIfIdentifier(s, lhs, Range(rhsLo, PosInf))
          s = meetIfIdentifier(s, rhs, Range(NegInf, lhsHi))
        }
        s
      case _ => state
    }
  }

  def narrowGreaterThan(cond: Call, state: VarState, branchTaken: Boolean): VarState = {
    if (cond.argument.size != 2) return state
    val lhs = cond.argument(1).asInstanceOf[Expression]
    val rhs = cond.argument(2).asInstanceOf[Expression]

    (evalExpr(lhs, state), evalExpr(rhs, state)) match {
      case (Range(lLo, lHi), Range(rLo, rHi)) =>
        var s = state
        if (branchTaken) {
          s = meetIfIdentifier(s, lhs, Range(rLo + Finite(1), PosInf))
          s = meetIfIdentifier(s, rhs, Range(NegInf, lHi + Finite(-1)))
        } else {
          val rhsHi = evalExpr(rhs, state).asInstanceOf[Range].hi
          val lhsLo = evalExpr(lhs, state).asInstanceOf[Range].lo
          s = meetIfIdentifier(s, lhs, Range(NegInf, rhsHi))
          s = meetIfIdentifier(s, rhs, Range(lhsLo, PosInf))
        }
        s
      case _ => state
    }
  }

  def narrowLessEqualsThan(cond: Call, state: VarState, branchTaken: Boolean): VarState = {
    if (cond.argument.size != 2) return state
    val lhs = cond.argument(1).asInstanceOf[Expression]
    val rhs = cond.argument(2).asInstanceOf[Expression]

    (evalExpr(lhs, state), evalExpr(rhs, state)) match {
      case (Range(lLo, lHi), Range(rLo, rHi)) =>
        var s = state
        if (branchTaken) {
          s = meetIfIdentifier(s, lhs, Range(NegInf, rHi))
          s = meetIfIdentifier(s, rhs, Range(lLo, PosInf))
        } else {
          val rhsLo = evalExpr(rhs, state).asInstanceOf[Range].lo
          val lhsHi = evalExpr(lhs, state).asInstanceOf[Range].hi
          s = meetIfIdentifier(s, lhs, Range(rhsLo + Finite(1), PosInf))
          s = meetIfIdentifier(s, rhs, Range(NegInf, lhsHi + Finite(-1)))
        }
        s
      case _ => state
    }
  }

  def narrowGreaterEqualsThan(cond: Call, state: VarState, branchTaken: Boolean): VarState = {
    if (cond.argument.size != 2) return state
    val lhs = cond.argument(1).asInstanceOf[Expression]
    val rhs = cond.argument(2).asInstanceOf[Expression]

    (evalExpr(lhs, state), evalExpr(rhs, state)) match {
      case (Range(lLo, lHi), Range(rLo, rHi)) =>
        var s = state
        if (branchTaken) {
          s = meetIfIdentifier(s, lhs, Range(rLo, PosInf))
          s = meetIfIdentifier(s, rhs, Range(NegInf, lHi))
        } else {
          val rhsHi = evalExpr(rhs, state).asInstanceOf[Range].hi
          val lhsLo = evalExpr(lhs, state).asInstanceOf[Range].lo
          s = meetIfIdentifier(s, lhs, Range(NegInf, rhsHi + Finite(-1)))
          s = meetIfIdentifier(s, rhs, Range(lhsLo + Finite(1), PosInf))
        }
        s
      case _ => state
    }
  }

  private def narrowOperand(e: Expression, state: VarState, assumeTrue: Boolean): VarState = e match {
    case c: Call => narrowForCondition(c, state, assumeTrue)
    case _       => state
  }

  def narrowForCondition(cond: Call, state: VarState, branchTaken: Boolean): VarState = cond.name match {
    case "<operator>.lessThan"         => narrowLessThan(cond, state, branchTaken)
    case "<operator>.greaterThan"      => narrowGreaterThan(cond, state, branchTaken)
    case "<operator>.lessEqualsThan"   => narrowLessEqualsThan(cond, state, branchTaken)
    case "<operator>.greaterEqualsThan" => narrowGreaterEqualsThan(cond, state, branchTaken)

    case "<operator>.logicalAnd" if cond.argument.size == 2 =>
      val lhs = cond.argument(1).asInstanceOf[Expression]
      val rhs = cond.argument(2).asInstanceOf[Expression]
      if (branchTaken) narrowOperand(rhs, narrowOperand(lhs, state, true), true)
      else joinStates(narrowOperand(lhs, state, false), narrowOperand(rhs, state, false))

    case "<operator>.logicalOr" if cond.argument.size == 2 =>
      val lhs = cond.argument(1).asInstanceOf[Expression]
      val rhs = cond.argument(2).asInstanceOf[Expression]
      if (branchTaken) joinStates(narrowOperand(lhs, state, true), narrowOperand(rhs, state, true))
      else narrowOperand(rhs, narrowOperand(lhs, state, false), false)

    case _                             => state
  }

  def analyzeMethod(method: Method, initialParamState: VarState = Map.empty): Map[Long, VarState] = {
    val cfgNodes = method.cfgNode.l
    if (cfgNodes.isEmpty) return Map.empty

    val outState    = mutable.Map.empty[Long, VarState]
    val visitCount  = mutable.Map.empty[Long, Int].withDefaultValue(0)
    val enqueued    = mutable.Set.empty[Long]
    val worklist    = mutable.Queue.empty[CfgNode]

    method.cfgFirst.headOption.foreach { entry =>
      worklist.enqueue(entry)
      enqueued += entry.id()
    }

    def inStateFor(node: CfgNode): VarState = {
      val allPreds = node.cfgPrev.l
      val preds = allPreds.filter(p => p.isInstanceOf[Method] || outState.contains(p.id()))
      if (allPreds.isEmpty) initialParamState
      else if (preds.isEmpty) Map.empty
      else
        preds
          .map { pred =>
            val predOut = pred match {
              case _: Method => initialParamState
              case _         => outState.getOrElse(pred.id(), Map.empty)
            }
            pred match {
              case cond: Call if isSupportedBranchCondition(cond) =>
                branchTakenFor(cond, node) match {
                  case Some(taken) => narrowForCondition(cond, predOut, taken)
                  case None        => predOut
                }
              case _ => predOut
            }
          }
          .reduce(joinStates)
    }

    val maxSteps = math.max(1000, cfgNodes.size * 50)
    var steps    = 0

    while (worklist.nonEmpty && steps < maxSteps) {
      steps += 1
      val node = worklist.dequeue()
      enqueued -= node.id()

      val in     = inStateFor(node)
      val rawOut = transfer(node, in)

      val previous = outState.get(node.id())
      val merged = previous match {
        case None          => rawOut
        case Some(prevOut) => joinStates(prevOut, rawOut)
      }
      val finalOut =
        if (visitCount(node.id()) >= 1)
          (previous.getOrElse(Map.empty).keySet ++ merged.keySet).map { k =>
            k -> stateOrTop(previous.getOrElse(Map.empty), k).widen(stateOrTop(merged, k))
          }.toMap
        else merged

      if (!previous.contains(finalOut)) {
        outState(node.id()) = finalOut
        visitCount(node.id()) += 1
        for (succ <- node.cfgNext.l if enqueued.add(succ.id())) worklist.enqueue(succ)
      }
    }

    outState.toMap
  }
}

object ValueRangeResults {
  private val perMethod = mutable.Map.empty[Long, Map[Long, IntraproceduralVRA.VarState]]

  def store(methodId: Long, states: Map[Long, IntraproceduralVRA.VarState]): Unit =
    perMethod(methodId) = states

  def clear(): Unit = perMethod.clear()

  private def inStateOf(node: CfgNode): IntraproceduralVRA.VarState = {
    val methodStates = Option(node.method).map(m => perMethod.getOrElse(m.id(), Map.empty)).getOrElse(Map.empty)
    val preds        = node.cfgPrev.l
    if (preds.isEmpty) Map.empty
    else
      preds
        .map { pred =>
          val predOut = methodStates.getOrElse(pred.id(), Map.empty)
          pred match {
            case cond: Call if IntraproceduralVRA.isSupportedBranchCondition(cond) =>
              IntraproceduralVRA.branchTakenFor(cond, node) match {
                case Some(taken) => IntraproceduralVRA.narrowForCondition(cond, predOut, taken)
                case None        => predOut
              }
            case _ => predOut
          }
        }
        .reduceOption((a, b) =>
          (a.keySet ++ b.keySet)
            .map(k => k -> a.getOrElse(k, Interval.Top).join(b.getOrElse(k, Interval.Top)))
            .toMap
        )
        .getOrElse(Map.empty)
  }

  def valueRangeOf(expr: Expression): Interval =
    IntraproceduralVRA.evalExpr(expr, inStateOf(expr))
}

object ValueRangeQueryApi {
  implicit class ExpressionValueRangeExt(expr: Expression) {
    def valueRange: Interval = ValueRangeResults.valueRangeOf(expr)
  }
}

class ValueRangeCpgPass(cpg: Cpg) extends ForkJoinParallelCpgPass[Method](cpg) {
  override def generateParts(): Array[Method] = cpg.method.toArray

  override def runOnPart(builder: DiffGraphBuilder, method: Method): Unit = {
    val _ = builder
    val states = IntraproceduralVRA.analyzeMethod(method)
    ValueRangeResults.store(method.id(), states)
  }
}
