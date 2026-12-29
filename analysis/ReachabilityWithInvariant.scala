package io.joern.vishap.reachability

import io.shiftleft.codepropertygraph.generated.nodes.{AstNode, Call, CfgNode, ControlStructure, Expression, Identifier, Literal, Method}
import io.shiftleft.semanticcpg.language._

object ReachabilityWithInvariant {

  private val globalConstMemo: scala.collection.mutable.Map[String, Option[Int]] = scala.collection.mutable.Map.empty
  private val constReturnMemo: scala.collection.mutable.Map[Long, Option[Int]] = scala.collection.mutable.Map.empty
  private val constCondMemo: scala.collection.mutable.Map[Long, Option[Boolean]] = scala.collection.mutable.Map.empty
  private val feasibilityMemo: scala.collection.mutable.Map[Long, FeasibilityInfo] = scala.collection.mutable.Map.empty
  private val trueArmIdsMemo: scala.collection.mutable.Map[Long, Set[Long]] = scala.collection.mutable.Map.empty
  private val falseArmIdsMemo: scala.collection.mutable.Map[Long, Set[Long]] = scala.collection.mutable.Map.empty
  private val trueArmNonEmptyMemo: scala.collection.mutable.Map[Long, Boolean] = scala.collection.mutable.Map.empty
  private val deadNodeMemo: scala.collection.mutable.Map[Long, Boolean] = scala.collection.mutable.Map.empty

  private def isGlobalIdent(e: Identifier): Boolean = e.code.startsWith("<global> ")

  private def cheapInt(e: Expression): Option[Int] =
    CapacityResolution.foldConstExpr(e.code).filter(v => v >= Int.MinValue && v <= Int.MaxValue).map(_.toInt)

  private def globalConstValue(name: String): Option[Int] = globalConstMemo.getOrElseUpdate(name, {
    val assigns = cpg.call.name("<operator>.assignment").l
      .flatMap(a => a.argument.l.headOption.collect { case i: Identifier if i.name == name => (i.name, a) })
    val vals = assigns.map { case (_, a) =>
      a.argument.l.drop(1).headOption.collect { case l: Literal => l }
        .flatMap(l => scala.util.Try(l.code.trim.stripSuffix("L").stripSuffix("U").toInt).toOption)
    }
    if (assigns.nonEmpty && vals.forall(_.isDefined) && vals.flatten.toSet.size == 1) vals.head else None
  })

  private def constReturnOfMethod(m: Method): Option[Int] = constReturnMemo.getOrElseUpdate(m.id(), {
    val rets = m.ast.isReturn.l
    val vals = rets.map(r => r.astChildren.l.collectFirst { case l: Literal => l }
      .flatMap(l => scala.util.Try(l.code.trim.stripSuffix("L").stripSuffix("U").toInt).toOption))
    if (rets.nonEmpty && vals.forall(_.isDefined) && vals.flatten.toSet.size == 1) vals.head else None
  })

  private def constReturnValue(c: Call): Option[Int] = {
    val callees = c.callee.l.filterNot(_.isExternal)
    val vals = callees.map(constReturnOfMethod)
    if (callees.nonEmpty && vals.forall(_.isDefined) && vals.flatten.toSet.size == 1) vals.head else None
  }

  private def constIntOf(e: Expression): Option[Int] = e match {
    case l: Literal => scala.util.Try(l.code.trim.stripSuffix("L").stripSuffix("U").toInt).toOption
    case i: Identifier if isGlobalIdent(i) => globalConstValue(i.name)
    case c: Call if c.argument.l.isEmpty && !c.name.startsWith("<operator>") => constReturnValue(c)
    case _ => None
  }

  private def constCond(e: Expression): Option[Boolean] = constCondMemo.getOrElseUpdate(e.id(), e match {
    case l: Literal =>
      val c = l.code.trim
      if (c == "true") Some(true) else if (c == "false") Some(false) else constIntOf(l).map(_ != 0)
    case i: Identifier if isGlobalIdent(i) => globalConstValue(i.name).map(_ != 0)
    case c: Call if c.argument.l.isEmpty && !c.name.startsWith("<operator>") => constReturnValue(c).map(_ != 0)
    case c: Call if c.name == "<operator>.logicalNot" && c.argument.l.size == 1 => constCond(c.argument(1)).map(!_)
    case c: Call if c.argument.l.size == 2 =>
      val op: Option[(Int, Int) => Boolean] = c.name match {
        case "<operator>.equals" => Some(_ == _)
        case "<operator>.notEquals" => Some(_ != _)
        case "<operator>.lessThan" => Some(_ < _)
        case "<operator>.lessEqualsThan" => Some(_ <= _)
        case "<operator>.greaterThan" => Some(_ > _)
        case "<operator>.greaterEqualsThan" => Some(_ >= _)
        case _ => None
      }
      for { f <- op; a <- constIntOf(c.argument(1)); b <- constIntOf(c.argument(2)) } yield f(a, b)
    case _ => None
  })

  case class FeasibilityInfo(hasConstIf: Boolean, constTripLoops: Map[Long, (Set[Long], Set[Long])])

  def feasibilityOf(m: Method): FeasibilityInfo = feasibilityMemo.getOrElseUpdate(m.id(), {
    val cstructs = m.ast.isControlStructure.l
    val hasConstIf = cstructs.exists(cs => cs.controlStructureType == "IF" &&
      cs.condition.headOption.exists { case e: Expression => constCond(e).isDefined; case _ => false })
    val constTrip: Map[Long, (Set[Long], Set[Long])] = cstructs.filter(_.controlStructureType == "FOR").flatMap { cs =>
      val kids = cs.astChildren.l.sortBy(_.order)
      if (kids.size >= 4) {
        val init = kids(0); val cond = kids(1)
        val initVal: Option[(String, Int)] = init.ast.isCall.name("<operator>.assignment").l.headOption.flatMap { a =>
          for {
            n <- a.argument.l.headOption.collect { case i: Identifier => i.name }
            v <- a.argument.l.drop(1).headOption.flatMap(cheapInt)
          } yield (n, v)
        }
        val runsAtLeastOnce = (cond, initVal) match {
          case (c: Call, Some((n, a))) if (c.name == "<operator>.lessThan" || c.name == "<operator>.lessEqualsThan") && c.argument.l.size == 2 =>
            c.argument.l.headOption.exists { case i: Identifier => i.name == n; case _ => false } &&
              c.argument.l.lift(1).flatMap(cheapInt).exists(b => if (c.name == "<operator>.lessThan") a < b else a <= b)
          case _ => false
        }
        if (runsAtLeastOnce) {
          var first: AstNode = cond
          var descending = true
          while (descending) {
            first match {
              case c: Call if c.argument.l.nonEmpty => first = c.argument.l.head
              case _ => descending = false
            }
          }
          Some(first.id().toLong -> ((init.ast.id.toSet, cs.ast.id.toSet)))
        } else None
      } else None
    }.toMap
    FeasibilityInfo(hasConstIf, constTrip)
  })

  def isDeadNode(n: CfgNode): Boolean = deadNodeMemo.getOrElseUpdate(n.id(), {
    var current: AstNode = n
    var dead = false
    var steps = 0
    while (!dead && steps < 40) {
      steps += 1
      scala.util.Try(current.astParent).toOption match {
        case Some(cs: ControlStructure) if cs.controlStructureType == "IF" =>
          cs.condition.headOption.flatMap { case e: Expression => constCond(e); case _ => None } match {
            case Some(true) => if (falseArmIdsMemo.getOrElseUpdate(cs.id(), cs.whenFalse.ast.id.toSet).contains(current.id())) dead = true
            case Some(false) => if (trueArmIdsMemo.getOrElseUpdate(cs.id(), cs.whenTrue.ast.id.toSet).contains(current.id())) dead = true
            case None => ()
          }
          current = cs
        case Some(_: Method) | None => steps = 99
        case Some(parent) => current = parent
      }
    }
    dead
  })

  def isInfeasibleEdge(pred: CfgNode, succ: CfgNode, info: FeasibilityInfo, at: CfgNode): Boolean = {
    val viaConstIf = info.hasConstIf && (pred match {
      case cond: Expression =>
        scala.util.Try(cond.astParent).toOption match {
          case Some(cs: ControlStructure) if cs.controlStructureType == "IF" && cs.condition.headOption.exists(_.id() == cond.id()) =>
            val inTrue = trueArmIdsMemo.getOrElseUpdate(cs.id(), cs.whenTrue.ast.id.toSet).contains(succ.id())
            val inFalse = falseArmIdsMemo.getOrElseUpdate(cs.id(), cs.whenFalse.ast.id.toSet).contains(succ.id())
            lazy val trueArmHasNodes = trueArmNonEmptyMemo.getOrElseUpdate(cs.id(),
              cs.whenTrue.ast.isCall.nonEmpty || cs.whenTrue.ast.isIdentifier.nonEmpty || cs.whenTrue.ast.isLiteral.nonEmpty || cs.whenTrue.ast.isReturn.nonEmpty)
            constCond(cond) match {
              case Some(true) => inFalse || (trueArmHasNodes && !inTrue)
              case Some(false) => inTrue
              case None => false
            }
          case _ => false
        }
      case _ => false
    })
    viaConstIf || info.constTripLoops.get(succ.id()).exists { case (initIds, loopIds) => initIds.contains(pred.id()) && !loopIds.contains(at.id()) }
  }

  def establishedOnAllPaths(at: CfgNode, factNodeIds: Set[Long]): Boolean = {
    val feasibility = feasibilityOf(at.method)
    var seen = Set(at.id())
    var frontier: List[CfgNode] = List(at)
    var reachedEntryWithoutFact = false
    var steps = 0
    while (frontier.nonEmpty && !reachedEntryWithoutFact && steps < 20000) {
      steps += 1
      val next = scala.collection.mutable.ListBuffer[CfgNode]()
      for (node <- frontier) {
        val preds = node.cfgPrev.l
        if (preds.isEmpty) {
          reachedEntryWithoutFact = true
        } else {
          for (p <- preds) {
            if (!factNodeIds.contains(p.id()) && !seen.contains(p.id()) &&
                !(feasibility.hasConstIf && isDeadNode(p)) && !isInfeasibleEdge(p, node, feasibility, at)) {
              seen = seen + p.id()
              next += p
            }
          }
        }
      }
      frontier = next.toList
    }
    !reachedEntryWithoutFact
  }

  def establishedOnAllPathsWithFallback(at: CfgNode, factNodeIds: Set[Long]): Boolean =
    establishedOnAllPaths(at, factNodeIds) || at.dominatedBy.toList.exists(n => factNodeIds.contains(n.id()))

  def establishedOnAllForwardPaths(from: CfgNode, factNodeIds: Set[Long]): Boolean = {
    val exit = from.method.methodReturn
    val feasibility = feasibilityOf(from.method)
    var seen = Set(exit.id())
    var frontier: List[CfgNode] = List(exit)
    var reachedFromWithoutFact = false
    var steps = 0
    while (frontier.nonEmpty && !reachedFromWithoutFact && steps < 20000) {
      steps += 1
      val next = scala.collection.mutable.ListBuffer[CfgNode]()
      for (node <- frontier) {
        for (p <- node.cfgPrev.l) {
          if (factNodeIds.contains(p.id())) {
            ()
          } else if (p.id() == from.id()) {
            reachedFromWithoutFact = true
          } else if (!seen.contains(p.id()) &&
                     !(feasibility.hasConstIf && isDeadNode(p)) && !isInfeasibleEdge(p, node, feasibility, exit)) {
            seen = seen + p.id()
            next += p
          }
        }
      }
      frontier = next.toList
    }
    !reachedFromWithoutFact
  }

  def establishedOnAllForwardPathsWithFallback(from: CfgNode, factNodeIds: Set[Long]): Boolean =
    establishedOnAllForwardPaths(from, factNodeIds) || from.postDominatedBy.toList.exists(n => factNodeIds.contains(n.id()))
}
