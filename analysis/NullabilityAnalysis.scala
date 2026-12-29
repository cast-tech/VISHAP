package io.joern.vishap.nullability

import flatgraph.DiffGraphBuilder
import io.shiftleft.codepropertygraph.generated.Cpg
import io.shiftleft.codepropertygraph.generated.nodes.{
  Call, CfgNode, ControlStructure, Expression, Identifier, Literal, Method
}
import io.shiftleft.passes.ForkJoinParallelCpgPass
import io.shiftleft.semanticcpg.language._

import scala.collection.mutable

sealed trait Nullability {
  def join(other: Nullability): Nullability
  def meet(other: Nullability): Nullability
}
case object NotNull extends Nullability {
  def join(other: Nullability): Nullability = other match {
    case NotNull => NotNull
    case _       => MaybeNull
  }
  def meet(other: Nullability): Nullability = other match {
    case DefinitelyNull => DefinitelyNull
    case _               => NotNull
  }
}
case object DefinitelyNull extends Nullability {
  def join(other: Nullability): Nullability = other match {
    case DefinitelyNull => DefinitelyNull
    case _              => MaybeNull
  }
  def meet(other: Nullability): Nullability = other match {
    case NotNull => NotNull
    case _       => DefinitelyNull
  }
}
case object MaybeNull extends Nullability {
  def join(other: Nullability): Nullability = MaybeNull
  def meet(other: Nullability): Nullability = other
}

object IntraproceduralNullability {

  type NullState = Map[String, Nullability]

  private def stateOrDefault(state: NullState, name: String): Nullability = state.getOrElse(name, NotNull)

  private def joinStates(a: NullState, b: NullState): NullState =
    (a.keySet ++ b.keySet).map(k => k -> stateOrDefault(a, k).join(stateOrDefault(b, k))).toMap

  private val nullableAllocCalls = Set("malloc", "calloc", "realloc", "OPENSSL_malloc", "OPENSSL_zalloc", "OPENSSL_realloc")

  private val knownNoReturnCalls = Set("exit", "abort", "_exit", "_Exit", "quick_exit", "longjmp")

  private val noReturnFunctionMemo = mutable.Map.empty[Long, Boolean]

  var extraNoReturnCheck: Method => Boolean = _ => false

  private def isNoReturnFunction(m: Method): Boolean =
    noReturnFunctionMemo.getOrElseUpdate(m.id(), {
      val exitPreds = m.methodReturn.cfgPrev.l
      exitPreds.nonEmpty && exitPreds.forall {
        case c: Call => knownNoReturnCalls.contains(c.name)
        case _       => false
      }
    })

  def transfer(node: CfgNode, inState: NullState): NullState = node match {
    case call: Call if call.name == "<operator>.assignment" && call.argument.size == 2 =>
      call.argument(1) match {
        case target: Identifier =>
          val rhs = call.argument(2) match {
            case cast: Call if cast.name == "<operator>.cast" && cast.argument.size == 2 => cast.argument(2)
            case other => other
          }
          val newVal: Nullability = rhs match {
            case i: Identifier if i.name == "NULL" || i.name == "0" => DefinitelyNull
            case lit: Literal if lit.code.trim == "0" || lit.code.trim == "NULL" => DefinitelyNull
            case i: Identifier => stateOrDefault(inState, i.name)
            case c: Call if Set("xmalloc", "xcalloc", "xrealloc", "xreallocarray", "xrecallocarray",
              "xstrdup", "xstrndup", "xmemdup").contains(c.name) => NotNull
            case c: Call if nullableAllocCalls.contains(c.name) => MaybeNull
            case c: Call if c.name.endsWith("newctx") || c.name.toLowerCase.contains("alloc") =>
              MaybeNull
            case _ => NotNull
          }
          inState.updated(target.name, newVal)
        case _ => inState
      }
    case call: Call
        if call.name != "<operator>.assignment" && !call.name.startsWith("<operator>") =>
      val addrOfVars = call.argument.l.flatMap {
        case a: Call if a.name == "<operator>.addressOf" && a.argument.size == 1 =>
          a.argument(1) match { case i: Identifier => Some(i.name); case _ => None }
        case _ => None
      }
      addrOfVars.foldLeft(inState)((s, n) => s.updated(n, NotNull))
    case _ => inState
  }

  private def comparedIdentName(e: Expression): Option[String] = e match {
    case i: Identifier if i.name != "NULL" => Some(i.name)
    case a: Call if a.name == "<operator>.assignment" && a.argument.size == 2 =>
      a.argument(1) match { case ti: Identifier => Some(ti.name); case _ => None }
    case _ => None
  }

  private def singleComparisonNarrowing(cond: Expression): Option[(String, Nullability, Nullability)] = cond match {
    case c: Call if (c.name == "<operator>.equals" || c.name == "<operator>.notEquals") && c.argument.size == 2 =>
      val args = c.argument.l
      val nameOpt = args.iterator.flatMap(a => comparedIdentName(a.asInstanceOf[Expression])).nextOption()
      val isNullRhs = args.exists {
        case i: Identifier => i.name == "NULL"
        case lit: Literal   => lit.code.trim == "0" || lit.code.trim == "NULL"
        case _              => false
      }
      if (isNullRhs) nameOpt.map { n =>
        if (c.name == "<operator>.equals") (n, DefinitelyNull, NotNull)
        else (n, NotNull, DefinitelyNull)
      } else None
    case c: Call if c.name == "<operator>.logicalNot" && c.argument.size == 1 =>
      comparedIdentName(c.argument(1).asInstanceOf[Expression]).map(n => (n, DefinitelyNull, NotNull))
    case i: Identifier =>
      Some((i.name, NotNull, DefinitelyNull))
    case _ => None
  }

  def narrowCondition(cond: Expression, state: NullState, branchTaken: Boolean): NullState = cond match {
    case c: Call if c.name == "<operator>.logicalAnd" && c.argument.size == 2 && branchTaken =>
      val s1 = narrowCondition(c.argument(1).asInstanceOf[Expression], state, true)
      narrowCondition(c.argument(2).asInstanceOf[Expression], s1, true)
    case c: Call if c.name == "<operator>.logicalOr" && c.argument.size == 2 && !branchTaken =>
      val s1 = narrowCondition(c.argument(1).asInstanceOf[Expression], state, false)
      narrowCondition(c.argument(2).asInstanceOf[Expression], s1, false)
    case _ =>
      singleComparisonNarrowing(cond) match {
        case Some((name, whenTrue, whenFalse)) =>
          val narrowedValue = if (branchTaken) whenTrue else whenFalse
          state.updated(name, stateOrDefault(state, name).meet(narrowedValue))
        case None => state
      }
  }

  def isSupportedBranchCondition(node: CfgNode): Boolean = node match {
    case c: Call
        if Set(
          "<operator>.equals", "<operator>.notEquals", "<operator>.logicalNot",
          "<operator>.logicalAnd", "<operator>.logicalOr"
        ).contains(c.name) =>
      c.astParent.isInstanceOf[ControlStructure]
    case _: Identifier => node.astParent.isInstanceOf[ControlStructure]
    case _              => false
  }

  def branchTakenFor(cond: CfgNode, successor: CfgNode): Option[Boolean] = cond.astParent match {
    case ifStmt: ControlStructure =>
      val trueIds  = ifStmt.whenTrue.ast.id.toSet
      val falseIds = ifStmt.whenFalse.ast.id.toSet
      if (trueIds.contains(successor.id())) Some(true)
      else if (falseIds.contains(successor.id())) Some(false)
      else if (ifStmt.controlStructureType == "IF" && falseIds.isEmpty) Some(false)
      else None
    case _ => None
  }

  def analyzeMethod(method: Method): Map[Long, NullState] = {
    val cfgNodes = method.cfgNode.l
    if (cfgNodes.isEmpty) return Map.empty

    val outState   = mutable.Map.empty[Long, NullState]
    val enqueued   = mutable.Set.empty[Long]
    val worklist   = mutable.Queue.empty[CfgNode]

    method.cfgFirst.headOption.foreach { entry =>
      worklist.enqueue(entry)
      enqueued += entry.id()
    }

    def isNoReturnCall(node: CfgNode): Boolean = node match {
      case c: Call =>
        knownNoReturnCalls.contains(c.name) || c.callee.l.exists(isNoReturnFunction) ||
          c.callee.l.exists(extraNoReturnCheck)
      case _       => false
    }

    def inStateFor(node: CfgNode): NullState = {
      val preds = node.cfgPrev.l.filterNot(isNoReturnCall)
      if (preds.isEmpty) Map.empty
      else
        preds
          .map { pred =>
            val predOut = outState.getOrElse(pred.id(), Map.empty)
            pred match {
              case cond: CfgNode if isSupportedBranchCondition(cond) =>
                branchTakenFor(cond, node) match {
                  case Some(taken) =>
                    narrowCondition(cond.asInstanceOf[Expression], predOut, taken)
                  case None => predOut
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

      val in  = inStateFor(node)
      val out = transfer(node, in)

      val previous = outState.get(node.id())
      val merged   = previous match {
        case None          => out
        case Some(prevOut) => joinStates(prevOut, out)
      }

      if (!previous.contains(merged)) {
        outState(node.id()) = merged
        for (succ <- node.cfgNext.l if enqueued.add(succ.id())) worklist.enqueue(succ)
      }
    }

    outState.toMap
  }
}

object NullabilityResults {
  private val perMethod = mutable.Map.empty[Long, Map[Long, IntraproceduralNullability.NullState]]

  def store(methodId: Long, states: Map[Long, IntraproceduralNullability.NullState]): Unit =
    perMethod(methodId) = states

  def clear(): Unit = perMethod.clear()

  private def inStateOf(node: CfgNode): IntraproceduralNullability.NullState = {
    val methodStates = Option(node.method).map(m => perMethod.getOrElse(m.id(), Map.empty)).getOrElse(Map.empty)
    val preds        = node.cfgPrev.l
    if (preds.isEmpty) Map.empty
    else
      preds
        .map { pred =>
          val predOut = methodStates.getOrElse(pred.id(), Map.empty)
          pred match {
            case cond: CfgNode if IntraproceduralNullability.isSupportedBranchCondition(cond) =>
              IntraproceduralNullability.branchTakenFor(cond, node) match {
                case Some(taken) =>
                  IntraproceduralNullability.narrowCondition(cond.asInstanceOf[Expression], predOut, taken)
                case None => predOut
              }
            case _ => predOut
          }
        }
        .reduceOption((a, b) =>
          (a.keySet ++ b.keySet)
            .map(k => k -> a.getOrElse(k, NotNull: Nullability).join(b.getOrElse(k, NotNull: Nullability)))
            .toMap
        )
        .getOrElse(Map.empty)
  }

  def nullabilityBefore(node: CfgNode, varName: String): Nullability =
    inStateOf(node).getOrElse(varName, NotNull)
}

class NullabilityCpgPass(cpg: Cpg) extends ForkJoinParallelCpgPass[Method](cpg) {
  override def generateParts(): Array[Method] = cpg.method.toArray

  override def runOnPart(builder: DiffGraphBuilder, method: Method): Unit = {
    val _ = builder
    val states = IntraproceduralNullability.analyzeMethod(method)
    NullabilityResults.store(method.id(), states)
  }
}
