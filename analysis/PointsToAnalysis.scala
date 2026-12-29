package io.joern.vishap.pointsto

import flatgraph.DiffGraphBuilder
import io.shiftleft.codepropertygraph.generated.Cpg
import io.shiftleft.codepropertygraph.generated.nodes.{
  Call, Expression, Identifier, Local, Method, MethodParameterIn
}
import io.shiftleft.passes.ForkJoinParallelCpgPass
import io.shiftleft.semanticcpg.language._

import scala.collection.mutable

sealed trait AbstractLocation { def declNodeId: Long }

final case class VarLocation(declNodeId: Long) extends AbstractLocation

final case class AllocLocation(declNodeId: Long) extends AbstractLocation

case class WriteEvent(cell: Int, writeCallId: Long, lineNumber: Int, rhs: Expression, throughAliasName: String)

case class ReadEvent(cell: Int, readCallId: Long, lineNumber: Int, lhs: Expression, throughAliasName: String)

final class MethodPointsTo(
  val cellOf: Map[Long, Int],
  val members: Map[Int, Set[AbstractLocation]],
  val pointeeCell: Map[Int, Int],
  val writesThroughAlias: List[WriteEvent],
  val readsThroughAlias: List[ReadEvent]
)

object IntraproceduralPointsTo {

  private val allocatorNames = Set("malloc", "calloc", "alloca", "realloc")

  def declOf(ident: Identifier): Option[AbstractLocation] =
    ident.refsTo.collectFirst {
      case l: Local              => VarLocation(l.id())
      case p: MethodParameterIn  => VarLocation(p.id())
    }

  private def isArrayIdent(ident: Identifier): Boolean =
    ident.refsTo.headOption.exists {
      case l: Local             => l.typeFullName.contains("[")
      case p: MethodParameterIn => p.typeFullName.contains("[")
      case _                    => false
    }

  private def isPointerType(typeFullName: String): Boolean = typeFullName.contains("*")

  private def unwrapCast(e: Expression): Expression = e match {
    case c: Call if c.name == "<operator>.cast" && c.argument.size == 2 => c.argument(2)
    case other                                                          => other
  }

  private final class UnionFind {
    private val parent = mutable.Map.empty[Int, Int]
    private val rank   = mutable.Map.empty[Int, Int]
    private var nextId = 0

    def fresh(): Int = {
      val id = nextId
      nextId += 1
      parent(id) = id
      rank(id) = 0
      id
    }

    def find(x: Int): Int = {
      var root = x
      while (parent(root) != root) root = parent(root)
      var cur = x
      while (cur != root) {
        val next = parent(cur)
        parent(cur) = root
        cur = next
      }
      root
    }

    def union(a: Int, b: Int): Int = {
      val ra = find(a)
      val rb = find(b)
      if (ra == rb) ra
      else {
        val (big, small) = if (rank(ra) >= rank(rb)) (ra, rb) else (rb, ra)
        parent(small) = big
        if (rank(ra) == rank(rb)) rank(big) += 1
        big
      }
    }
  }

  def analyzeMethod(m: Method): MethodPointsTo = {
    val uf         = new UnionFind
    val cellOfDecl = mutable.Map.empty[Long, Int]
    val members    = mutable.Map.empty[Int, mutable.Set[AbstractLocation]]
    val pointeeOf  = mutable.Map.empty[Int, Int]
    val writes     = mutable.ListBuffer.empty[WriteEvent]
    val reads      = mutable.ListBuffer.empty[ReadEvent]

    def find(c: Int): Int = uf.find(c)

    def cellForLoc(loc: AbstractLocation): Int = {
      val raw = cellOfDecl.getOrElseUpdate(
        loc.declNodeId, {
          val c = uf.fresh()
          members(c) = mutable.Set(loc)
          c
        }
      )
      find(raw)
    }

    def unify(cellA: Int, cellB: Int): Int = {
      val ra = find(cellA)
      val rb = find(cellB)
      if (ra == rb) ra
      else {
        val priorPointeeA = pointeeOf.get(ra)
        val priorPointeeB = pointeeOf.get(rb)
        val merged        = uf.union(ra, rb)
        val other         = if (merged == ra) rb else ra

        members(merged) = members.getOrElse(merged, mutable.Set.empty) ++ members.getOrElse(other, mutable.Set.empty)
        members.remove(other)
        pointeeOf.remove(other)

        (priorPointeeA, priorPointeeB) match {
          case (Some(pa), Some(pb)) => pointeeOf(merged) = find(unify(pa, pb))
          case (Some(pa), None)     => pointeeOf(merged) = find(pa)
          case (None, Some(pb))     => pointeeOf(merged) = find(pb)
          case (None, None)         => ()
        }
        merged
      }
    }

    def refOf(cellId: Int): Int = {
      val r = find(cellId)
      pointeeOf.get(r) match {
        case Some(p) => find(p)
        case None =>
          val fresh = uf.fresh()
          pointeeOf(r) = fresh
          fresh
      }
    }

    m.ast.isCall.name("<operator>.assignment").l.foreach { assign =>
      if (assign.argument.size == 2) {
        val target = assign.argument(1)
        val rhs    = unwrapCast(assign.argument(2))
        val line   = assign.lineNumber.getOrElse(-1)

        target match {

          case p: Identifier =>
            declOf(p).foreach { pLoc =>
              val pCell = cellForLoc(pLoc)
              rhs match {
                case addrOf: Call if addrOf.name == "<operator>.addressOf" && addrOf.argument.size == 1 =>
                  addrOf.argument(1) match {
                    case x: Identifier => declOf(x).foreach(xLoc => unify(refOf(pCell), cellForLoc(xLoc)))
                    case _             => ()
                  }

                case q: Identifier =>
                  declOf(q).foreach { qLoc =>
                    if (isArrayIdent(q)) unify(refOf(pCell), cellForLoc(qLoc))
                    else if (isPointerType(p.typeFullName) && isPointerType(q.typeFullName))
                      unify(refOf(pCell), refOf(cellForLoc(qLoc)))
                  }

                case allocCall: Call if allocatorNames.contains(allocCall.name) =>
                  unify(refOf(pCell), cellForLoc(AllocLocation(allocCall.id())))

                case load: Call if load.name == "<operator>.indirection" && load.argument.size == 1 =>
                  load.argument(1) match {
                    case q: Identifier =>
                      declOf(q).foreach { qLoc =>
                        val pointee = refOf(cellForLoc(qLoc))
                        if (isPointerType(p.typeFullName)) unify(pCell, pointee)
                        reads += ReadEvent(pointee, assign.id(), line, p, q.name)
                      }
                    case _ => ()
                  }

                case idx: Call if idx.name == "<operator>.indirectIndexAccess" && idx.argument.size == 2 =>
                  idx.argument(1) match {
                    case base: Identifier =>
                      declOf(base).foreach { baseLoc =>
                        val pointee = refOf(cellForLoc(baseLoc))
                        if (isPointerType(p.typeFullName)) unify(pCell, pointee)
                        reads += ReadEvent(pointee, assign.id(), line, p, base.name)
                      }
                    case _ => ()
                  }

                case arith: Call
                    if (arith.name == "<operator>.addition" || arith.name == "<operator>.subtraction") &&
                      arith.argument.size == 2 =>
                  arith.argument.l.collectFirst { case i: Identifier if isPointerType(i.typeFullName) => i }
                    .foreach(q => declOf(q).foreach(qLoc => unify(refOf(pCell), refOf(cellForLoc(qLoc)))))

                case _ => ()
              }
            }

          case store: Call if store.name == "<operator>.indirection" && store.argument.size == 1 =>
            store.argument(1) match {
              case base: Identifier =>
                declOf(base).foreach { baseLoc =>
                  val pointee = refOf(cellForLoc(baseLoc))
                  rhs match {
                    case q: Identifier if isPointerType(q.typeFullName) =>
                      declOf(q).foreach(qLoc => unify(pointee, refOf(cellForLoc(qLoc))))
                    case _ => ()
                  }
                  writes += WriteEvent(pointee, assign.id(), line, rhs, base.name)
                }
              case _ => ()
            }

          case storeIdx: Call if storeIdx.name == "<operator>.indirectIndexAccess" && storeIdx.argument.size == 2 =>
            storeIdx.argument(1) match {
              case base: Identifier =>
                declOf(base).foreach { baseLoc =>
                  val pointee = refOf(cellForLoc(baseLoc))
                  rhs match {
                    case q: Identifier if isPointerType(q.typeFullName) =>
                      declOf(q).foreach(qLoc => unify(pointee, refOf(cellForLoc(qLoc))))
                    case _ => ()
                  }
                  writes += WriteEvent(pointee, assign.id(), line, rhs, base.name)
                }
              case _ => ()
            }

          case fieldAccess: Call
              if (fieldAccess.name == "<operator>.fieldAccess" || fieldAccess.name == "<operator>.indirectFieldAccess") &&
                fieldAccess.argument.size == 2 =>
            fieldAccess.argument(1) match {
              case idxAccess: Call if idxAccess.name == "<operator>.indirectIndexAccess" && idxAccess.argument.size == 2 =>
                idxAccess.argument(1) match {
                  case base: Identifier =>
                    declOf(base).foreach { baseLoc => writes += WriteEvent(refOf(cellForLoc(baseLoc)), assign.id(), line, rhs, base.name) }
                  case _ => ()
                }
              case base: Identifier =>
                declOf(base).foreach { baseLoc => writes += WriteEvent(refOf(cellForLoc(baseLoc)), assign.id(), line, rhs, base.name) }
              case _ => ()
            }

          case _ => ()
        }
      }
    }

    new MethodPointsTo(
      cellOf = cellOfDecl.map { case (declId, raw) => declId -> find(raw) }.toMap,
      members = members.map { case (c, s) => c -> s.toSet }.toMap,
      pointeeCell = pointeeOf.map { case (c, p) => find(c) -> find(p) }.toMap,
      writesThroughAlias = writes.map(w => w.copy(cell = find(w.cell))).toList,
      readsThroughAlias = reads.map(r => r.copy(cell = find(r.cell))).toList
    )
  }
}

object PointsToResults {
  private val perMethod = mutable.Map.empty[Long, MethodPointsTo]

  def store(methodId: Long, result: MethodPointsTo): Unit = perMethod(methodId) = result

  def clear(): Unit = perMethod.clear()

  def resultFor(methodId: Long): Option[MethodPointsTo] = perMethod.get(methodId)

  private def methodOf(expr: Expression): Option[Method] = Option(expr.method)

  private def cellOfExpr(expr: Expression): Option[Int] = expr match {
    case ident: Identifier =>
      for {
        m    <- methodOf(ident)
        mp   <- resultFor(m.id())
        loc  <- IntraproceduralPointsTo.declOf(ident)
        cell <- mp.cellOf.get(loc.declNodeId)
      } yield cell
    case _ => None
  }

  def pointeeLocations(expr: Expression): Set[AbstractLocation] =
    (for {
      m       <- methodOf(expr)
      mp      <- resultFor(m.id())
      cell    <- cellOfExpr(expr)
      pointee <- mp.pointeeCell.get(cell)
      locs    <- mp.members.get(pointee)
    } yield locs).getOrElse(Set.empty)

  def mayAlias(a: Expression, b: Expression): Boolean = {
    val pa = pointeeLocations(a)
    val pb = pointeeLocations(b)
    pa.nonEmpty && pb.nonEmpty && pa.intersect(pb).nonEmpty
  }

  def singletonPointee(expr: Expression): Option[AbstractLocation] = {
    val locs = pointeeLocations(expr)
    if (locs.size == 1) locs.headOption else None
  }

  def writesThroughAnyAlias(target: Expression, beforeLine: Int): List[WriteEvent] =
    (for {
      m       <- methodOf(target)
      mp      <- resultFor(m.id())
      cell    <- cellOfExpr(target)
      pointee <- mp.pointeeCell.get(cell)
    } yield mp.writesThroughAlias.filter(w => w.cell == pointee && w.lineNumber < beforeLine)).getOrElse(Nil)

  def isArrayLocation(loc: AbstractLocation): Boolean = loc match {
    case VarLocation(declNodeId) =>
      cpg.local.filter(_.id() == declNodeId).typeFullName.headOption.exists(_.contains("[")) ||
        cpg.method.parameter.filter(_.id() == declNodeId).typeFullName.headOption.exists(_.contains("["))
    case _ => false
  }

  private lazy val globalAggregateInits: Set[(String, String)] =
    cpg.method.name("<global>").ast.isCall.name("<operator>.assignment").l.flatMap { a =>
      val targetNameOpt = a.argument.l.headOption.collect { case i: Identifier => i.name }
      val rhsIsAggInit = a.argument.l.drop(1).headOption.exists {
        case c: Call => c.name == "<operator>.arrayInitializer"
        case _       => false
      }
      if (rhsIsAggInit) targetNameOpt.map(n => (a.method.filename, n)) else None
    }.toSet

  def hasGlobalAggregateInit(loc: AbstractLocation): Boolean = loc match {
    case VarLocation(declNodeId) =>
      cpg.local.filter(_.id() == declNodeId).headOption.exists { l =>
        globalAggregateInits.contains((l.method.filename.headOption.getOrElse(""), l.name))
      }
    case _ => false
  }
}

object PointsToQueryApi {
  implicit class ExpressionPointsToExt(expr: Expression) {
    def pointeeLocations: Set[AbstractLocation] = PointsToResults.pointeeLocations(expr)
    def mayAlias(other: Expression): Boolean    = PointsToResults.mayAlias(expr, other)
  }
}

class PointsToCpgPass(cpg: Cpg) extends ForkJoinParallelCpgPass[Method](cpg) {
  override def generateParts(): Array[Method] = cpg.method.toArray

  override def runOnPart(builder: DiffGraphBuilder, method: Method): Unit = {
    val _      = builder
    val result = IntraproceduralPointsTo.analyzeMethod(method)
    PointsToResults.store(method.id(), result)
  }
}

object PointsToTaintRelay {

  def relayedTaintSources(m: Method)(isTaintedRhs: Expression => Boolean): List[Expression] =
    PointsToResults.resultFor(m.id()) match {
      case None => Nil
      case Some(mp) =>
        val taintedCells: Set[Int] = mp.writesThroughAlias.iterator.collect {
          case w if isTaintedRhs(w.rhs) => w.cell
        }.toSet
        if (taintedCells.isEmpty) Nil
        else mp.readsThroughAlias.collect { case r if taintedCells.contains(r.cell) => r.lhs }
    }

  def relayedTaintFromCallerAddressOf(callee: Method)(isCallerArgTainted: Expression => Boolean): List[Expression] =
    PointsToResults.resultFor(callee.id()) match {
      case None => Nil
      case Some(mp) if mp.readsThroughAlias.isEmpty => Nil
      case Some(mp) =>
        val paramPointeeCell: Map[Int, Int] = callee.parameter.l.flatMap { p =>
          for {
            cell    <- mp.cellOf.get(p.id())
            pointee <- mp.pointeeCell.get(cell)
          } yield p.index -> pointee
        }.toMap
        if (paramPointeeCell.isEmpty) Nil
        else {
          val taintedPointeeCells: Set[Int] = callee.callIn.l.flatMap { callSite =>
            callSite.argument.l.flatMap { arg =>
              paramPointeeCell.get(arg.argumentIndex).flatMap { pointeeCell =>
                arg match {
                  case addr: Call if addr.name == "<operator>.addressOf" && addr.argument.size == 1 =>
                    addr.argument(1) match {
                      case target: Identifier if isCallerArgTainted(target) => Some(pointeeCell)
                      case _ => None
                    }
                  case _ => None
                }
              }
            }
          }.toSet
          if (taintedPointeeCells.isEmpty) Nil
          else mp.readsThroughAlias.collect { case r if taintedPointeeCells.contains(r.cell) => r.lhs }
        }
    }

  def relayedTaintFromCallerArrayPass(callee: Method)(isCallerWriteTainted: Expression => Boolean): List[Expression] =
    PointsToResults.resultFor(callee.id()) match {
      case None => Nil
      case Some(mp) if mp.readsThroughAlias.isEmpty => Nil
      case Some(mp) =>
        val paramPointeeCell: Map[Int, Int] = callee.parameter.l.flatMap { p =>
          for {
            cell    <- mp.cellOf.get(p.id())
            pointee <- mp.pointeeCell.get(cell)
          } yield p.index -> pointee
        }.toMap
        if (paramPointeeCell.isEmpty) Nil
        else {
          val taintedPointeeCells: Set[Int] = callee.callIn.l.flatMap { callSite =>
            callSite.argument.l.flatMap { arg =>
              paramPointeeCell.get(arg.argumentIndex).flatMap { pointeeCell =>
                arg match {
                  case target: Identifier =>
                    val callerHasTaintedWrite = Option(target.method).flatMap(m => PointsToResults.resultFor(m.id())).exists { callerMp =>
                      callerMp.writesThroughAlias.exists { w =>
                        w.throughAliasName == target.name && isCallerWriteTainted(w.rhs)
                      }
                    }
                    if (callerHasTaintedWrite) Some(pointeeCell) else None
                  case _ => None
                }
              }
            }
          }.toSet
          if (taintedPointeeCells.isEmpty) Nil
          else mp.readsThroughAlias.collect { case r if taintedPointeeCells.contains(r.cell) => r.lhs }
        }
    }
}
