package io.joern.vishap.functionsummary

import io.shiftleft.codepropertygraph.generated.Cpg
import io.shiftleft.codepropertygraph.generated.nodes.{
  Call, ControlStructure, Expression, Identifier, Method
}
import io.shiftleft.semanticcpg.language._

import scala.collection.mutable

case class FunctionSummary(
    methodId: Long,
    returnTainted: Boolean,
    taintedOutParams: Set[Int],
    taintPassThroughParams: Set[Int],
    allocatesNonZeroing: Boolean,
    freesParams: Set[Int],
    writesParams: Set[Int],
    validatesParams: Set[Int],
    returnsStackAddress: Boolean,
    allocKind: Option[String],
    freeKind: Map[Int, String],
    isNoReturn: Boolean,
    complete: Boolean,
    completenessReason: String
)

object FunctionSummary {

  def conservativeDefault(m: Method, reason: String): FunctionSummary = {
    val allParams = m.parameter.l.map(_.index).toSet
    FunctionSummary(
      methodId = m.id(),
      returnTainted = true,
      taintedOutParams = allParams,
      taintPassThroughParams = allParams,
      allocatesNonZeroing = false,
      freesParams = Set.empty,
      writesParams = allParams,
      validatesParams = Set.empty,
      returnsStackAddress = false,
      allocKind = None,
      freeKind = Map.empty,
      isNoReturn = false,
      complete = false,
      completenessReason = reason
    )
  }
}

object FunctionSummaryGraph {
  private var edgesCache: Map[Long, List[Long]]   = Map.empty
  private var orderCache: List[List[Long]]        = Nil
  private var builtForCpg: Option[Cpg]            = None

  def clear(): Unit = {
    edgesCache = Map.empty
    orderCache = Nil
    builtForCpg = None
  }

  private def buildEdges(cpg: Cpg): Map[Long, List[Long]] =
    cpg.method.l.map { m =>
      val callSites = m.ast.isCall.filter(c => !c.name.startsWith("<operator>") || c.name == "<operator>.pointerCall").l
      val callees = callSites.flatMap(call => CheckerCommon.resolvedCallees(call).filterNot(_.isExternal).map(_.id())).distinct
      m.id() -> callees
    }.toMap

  private def tarjanSCCs(nodeIds: Iterable[Long], edgesOf: Long => List[Long]): List[List[Long]] = {
    val index    = mutable.Map.empty[Long, Int]
    val lowlink  = mutable.Map.empty[Long, Int]
    val onStack  = mutable.Set.empty[Long]
    val sccStack = mutable.ArrayBuffer.empty[Long]
    var counter  = 0
    val sccs     = mutable.ArrayBuffer.empty[List[Long]]

    final class Frame(val v: Long, val successors: Iterator[Long]) {
      var pendingChild: Long = -1L
    }

    for (start <- nodeIds if !index.contains(start)) {
      val work = mutable.ArrayBuffer.empty[Frame]
      index(start) = counter
      lowlink(start) = counter
      counter += 1
      sccStack += start
      onStack += start
      work += new Frame(start, edgesOf(start).iterator)

      while (work.nonEmpty) {
        val frame = work.last
        if (frame.pendingChild != -1L) {
          lowlink(frame.v) = math.min(lowlink(frame.v), lowlink(frame.pendingChild))
          frame.pendingChild = -1L
        }
        if (frame.successors.hasNext) {
          val w = frame.successors.next()
          if (!index.contains(w)) {
            index(w) = counter
            lowlink(w) = counter
            counter += 1
            sccStack += w
            onStack += w
            frame.pendingChild = w
            work += new Frame(w, edgesOf(w).iterator)
          } else if (onStack.contains(w)) {
            lowlink(frame.v) = math.min(lowlink(frame.v), index(w))
          }
        } else {
          work.remove(work.length - 1)
          if (lowlink(frame.v) == index(frame.v)) {
            val component = mutable.ArrayBuffer.empty[Long]
            var popped = -1L
            while (popped != frame.v) {
              popped = sccStack.remove(sccStack.length - 1)
              onStack -= popped
              component += popped
            }
            sccs += component.toList
          }
        }
      }
    }
    sccs.toList
  }

  private def ensureBuilt(cpg: Cpg): Unit =
    if (!builtForCpg.contains(cpg)) {
      edgesCache = buildEdges(cpg)
      orderCache = tarjanSCCs(edgesCache.keys, id => edgesCache.getOrElse(id, Nil))
      builtForCpg = Some(cpg)
    }

  def processingOrder(cpg: Cpg): List[List[Long]] = {
    ensureBuilt(cpg)
    orderCache
  }

  def calleesOf(cpg: Cpg, methodId: Long): List[Long] = {
    ensureBuilt(cpg)
    edgesCache.getOrElse(methodId, Nil)
  }

  def isNonTrivial(cpg: Cpg, scc: List[Long]): Boolean = {
    ensureBuilt(cpg)
    scc.size > 1 || (scc.headOption.exists(id => edgesCache.getOrElse(id, Nil).contains(id)))
  }
}

object FunctionSummaryResults {
  private val perMethod = mutable.Map.empty[Long, FunctionSummary]

  def clear(): Unit = {
    perMethod.clear()
    FunctionSummaryGraph.clear()
  }

  def store(methodId: Long, summary: FunctionSummary): Unit = perMethod(methodId) = summary

  def resultFor(methodId: Long): Option[FunctionSummary] = perMethod.get(methodId)
}

object FunctionSummaryQueryApi {

  def summaryFor(m: Method): FunctionSummary =
    FunctionSummaryResults.resultFor(m.id()).getOrElse(FunctionSummary.conservativeDefault(m, "not-yet-computed"))

  def summaryAtCallSite(call: Call): FunctionSummary = {
    val candidates = CheckerCommon.resolvedCallees(call).filterNot(_.isExternal)
    candidates match {
      case Nil =>
        FunctionSummary(
          methodId = -1L,
          returnTainted = true,
          taintedOutParams = call.argument.l.map(_.argumentIndex).toSet,
          taintPassThroughParams = Set.empty,
          allocatesNonZeroing = false,
          freesParams = Set.empty,
          writesParams = call.argument.l.map(_.argumentIndex).toSet,
          validatesParams = Set.empty,
          returnsStackAddress = false,
          allocKind = None,
          freeKind = Map.empty,
          isNoReturn = false,
          complete = false,
          completenessReason = "external-callee"
        )
      case List(single) => summaryFor(single)
      case many =>
        val summaries = many.map(summaryFor)
        val allocKinds = summaries.flatMap(_.allocKind).toSet
        val mergedAllocKind = if (allocKinds.size == 1) Some(allocKinds.head) else None
        val freeKindKeys = summaries.flatMap(_.freeKind.keySet).toSet
        val mergedFreeKind = freeKindKeys.flatMap { k =>
          val kinds = summaries.flatMap(_.freeKind.get(k)).toSet
          if (kinds.size == 1) Some(k -> kinds.head) else None
        }.toMap
        FunctionSummary(
          methodId = -1L,
          returnTainted = summaries.exists(_.returnTainted),
          taintedOutParams = summaries.flatMap(_.taintedOutParams).toSet,
          taintPassThroughParams = summaries.flatMap(_.taintPassThroughParams).toSet,
          allocatesNonZeroing = summaries.exists(_.allocatesNonZeroing),
          freesParams = summaries.flatMap(_.freesParams).toSet,
          writesParams = summaries.flatMap(_.writesParams).toSet,
          validatesParams = summaries.map(_.validatesParams).reduce(_ intersect _),
          returnsStackAddress = summaries.exists(_.returnsStackAddress),
          allocKind = mergedAllocKind,
          freeKind = mergedFreeKind,
          isNoReturn = summaries.forall(_.isNoReturn),
          complete = false,
          completenessReason = "overapprox-callee"
        )
    }
  }
}

object FunctionSummaryBody {

  private def outputArgTaintedNames(m: Method): Set[String] =
    m.ast.isCall.l.flatMap { c =>
      val argPos = c.name match {
        case "fgets" | "fgetws" => Some(1)
        case "fscanf"           => Some(3)
        case "recv"             => Some(2)
        case _                  => None
      }
      argPos.flatMap(pos => c.argument.l.find(_.argumentIndex == pos)).flatMap(CheckerCommon.bufferBaseName)
    }.toSet

  private def returnValueTaintedNames(m: Method): Set[String] =
    m.ast.isCall.filter(_.name == "<operator>.assignment").l.flatMap { a =>
      a.argument.l match {
        case List(lhs: Identifier, rhs: Call) if rhs.name == "getenv" || rhs.name == "rand" => Some(lhs.name)
        case _                                                                              => None
      }
    }.toSet

  def ownBodyTaintedNames(m: Method): Set[String] = outputArgTaintedNames(m) ++ returnValueTaintedNames(m)

  def isAssignTarget(i: Identifier): Boolean = i.inCall.l.exists { c =>
    c.name == "<operator>.assignment" && c.argument.l.headOption.exists(_.id() == i.id())
  }

  def isAddressOfOperand(i: Identifier): Boolean = i.inCall.l.exists { c =>
    c.name == "<operator>.addressOf" && c.argument.l.headOption.exists(_.id() == i.id())
  }

  private val FREE_FUNCTION_NAMES = Set("free", "kfree", "g_free", "av_free", "Free", "HeapFree", "<operator>.delete")

  def ownBodyFreesParams(m: Method): Set[Int] =
    m.parameter.l.filter { p =>
      val paramName = p.name
      m.ast.isCall.filter(c => FREE_FUNCTION_NAMES.contains(c.name)).l.flatMap(_.argument.l.headOption).exists {
        case fa: Call if fa.name == "<operator>.fieldAccess" || fa.name == "<operator>.indirectFieldAccess" =>
          fa.argument.l.headOption.exists { case i: Identifier => i.name == paramName; case _ => false } &&
            !m.ast.isCall.filter(_.name == "<operator>.assignment").exists(_.argument.l.headOption.exists(_.code == fa.code)) &&
            !m.ast.isCall.filter(_.name == "memset").exists(_.argument.l.headOption.exists { case i: Identifier => i.name == paramName; case _ => false })
        case i: Identifier => i.name == paramName
        case _ => false
      }
    }.map(_.index).toSet

  def ownBodyWritesParams(m: Method): Set[Int] =
    m.parameter.l.filter { p =>
      m.ast.isIdentifier.name(p.name).l.exists(i => isAssignTarget(i) || isAddressOfOperand(i))
    }.map(_.index).toSet

  private val ALLOCATOR_NAMES = Set("alloca", "_alloca", "ALLOCA", "malloc")

  private def isAllocatorCall(e: Expression): Boolean = e match {
    case c: Call if ALLOCATOR_NAMES.contains(c.name) => true
    case c: Call if c.name == "<operator>.new"       => c.code.contains("[") && !c.code.trim.matches("(?s).*\\]\\s*\\(\\s*\\).*")
    case c: Call if c.name == "<operator>.cast"      => c.argument.l.lastOption.exists(isAllocatorCall)
    case _                                            => false
  }

  def directAllocatesNonZeroing(m: Method, returnExprs: List[Expression], assignedReturnNames: Set[String]): Boolean =
    returnExprs.exists(isAllocatorCall) ||
      m.ast.isCall.filter(_.name == "<operator>.assignment").l.exists { a =>
        a.argument.l match {
          case List(lhs: Identifier, rhs) if assignedReturnNames.contains(lhs.name) => isAllocatorCall(rhs)
          case _                                                                    => false
        }
      }

  val STACK_ALLOC_NAMES: Set[String] = Set("alloca", "_alloca", "ALLOCA")

  private def isFieldOrIndexAccessExpr(e: Expression): Boolean = e match {
    case c: Call => Set("<operator>.fieldAccess", "<operator>.indirectFieldAccess", "<operator>.indirectIndexAccess").contains(c.name)
    case _       => false
  }

  private def isAddressOfStackish(e: Expression, m: Method): Boolean = e match {
    case c: Call if c.name == "<operator>.addressOf" =>
      c.argument.l.headOption.exists {
        case i: Identifier            => m.local.name(i.name).nonEmpty
        case fa: Expression if isFieldOrIndexAccessExpr(fa) => true
        case _                        => false
      }
    case c: Call if STACK_ALLOC_NAMES.contains(c.name) => true
    case _ => false
  }

  private def isBareFixedArrayLocal(e: Expression, m: Method): Boolean = e match {
    case i: Identifier => m.local.name(i.name).typeFullName.l.headOption.exists(_.contains("["))
    case _              => false
  }

  def ownBodyReturnsStackAddress(m: Method, returnExprs: List[Expression], assignedReturnNames: Set[String]): Boolean =
    returnExprs.exists(e => isAddressOfStackish(e, m) || isBareFixedArrayLocal(e, m)) ||
      m.ast.isCall.filter(_.name == "<operator>.assignment").l.exists { a =>
        a.argument.l match {
          case List(lhs: Identifier, rhs) if assignedReturnNames.contains(lhs.name) =>
            isAddressOfStackish(rhs, m) || isBareFixedArrayLocal(rhs, m)
          case _ => false
        }
      }

  val MALLOC_FAMILY_NAMES: Set[String] = Set("malloc", "calloc", "realloc", "strdup", "wcsdup")

  private def allocKindOfExpr(e: Expression): Option[String] = e match {
    case c: Call if MALLOC_FAMILY_NAMES.contains(c.name)                        => Some("malloc-family")
    case c: Call if c.name == "<operator>.new" && c.argument.l.size == 1        => Some("new")
    case c: Call if c.name == "<operator>.cast"                                  => c.argument.l.lastOption.flatMap(allocKindOfExpr)
    case _                                                                       => None
  }

  def ownBodyAllocKind(m: Method, returnExprs: List[Expression], assignedReturnNames: Set[String]): Option[String] =
    returnExprs.flatMap(allocKindOfExpr).headOption.orElse {
      m.ast.isCall.filter(_.name == "<operator>.assignment").l.flatMap { a =>
        a.argument.l match {
          case List(lhs: Identifier, rhs) if assignedReturnNames.contains(lhs.name) => allocKindOfExpr(rhs)
          case _                                                                    => None
        }
      }.headOption
    }

  private val DELETE_NAME = "<operator>.delete"
  private val FREE_ONLY_NAMES: Set[String] = FREE_FUNCTION_NAMES - DELETE_NAME

  def ownBodyFreeKind(m: Method): Map[Int, String] =
    m.parameter.l.flatMap { p =>
      val paramName = p.name
      def matchesFamily(names: Set[String]): Boolean =
        m.ast.isCall.filter(c => names.contains(c.name)).l.flatMap(_.argument.l.headOption).exists {
          case fa: Call if fa.name == "<operator>.fieldAccess" || fa.name == "<operator>.indirectFieldAccess" =>
            fa.argument.l.headOption.exists { case i: Identifier => i.name == paramName; case _ => false } &&
              !m.ast.isCall.filter(_.name == "<operator>.assignment").exists(_.argument.l.headOption.exists(_.code == fa.code)) &&
              !m.ast.isCall.filter(_.name == "memset").exists(_.argument.l.headOption.exists { case i: Identifier => i.name == paramName; case _ => false })
          case i: Identifier => i.name == paramName
          case _             => false
        }
      if (matchesFamily(Set(DELETE_NAME))) Some(p.index -> "delete")
      else if (matchesFamily(FREE_ONLY_NAMES)) Some(p.index -> "free-family")
      else None
    }.toMap

  val KNOWN_NORETURN_NAMES: Set[String] = Set("exit", "abort", "_exit", "_Exit", "quick_exit", "longjmp")

  def ownBodyIsNoReturn(m: Method): Boolean = {
    val exitPreds = m.methodReturn.cfgPrev.l
    exitPreds.nonEmpty && exitPreds.forall {
      case c: Call if KNOWN_NORETURN_NAMES.contains(c.name) => true
      case c: Call =>
        val candidates = CheckerCommon.resolvedCallees(c).filterNot(_.isExternal)
        candidates.nonEmpty && candidates.forall(callee => FunctionSummaryQueryApi.summaryFor(callee).isNoReturn)
      case _ => false
    }
  }

  private val COMPARISON_OPS = Set(
    "<operator>.lessThan", "<operator>.greaterThan", "<operator>.lessEqualsThan",
    "<operator>.greaterEqualsThan", "<operator>.equals", "<operator>.notEquals"
  )
  private val ABORT_LIKE_NAMES = Set("abort", "exit", "_exit")

  val MODELED_EXTERNAL_NAMES: Set[String] =
    Set("fgets", "fgetws", "fscanf", "recv", "getenv", "rand",
      "strcpy", "strcat", "strncpy", "strncat", "strdup", "strndup",
      "memcpy", "memset", "memmove", "sprintf", "snprintf") ++
      FREE_FUNCTION_NAMES ++ ALLOCATOR_NAMES ++ ABORT_LIKE_NAMES

  private def enclosingIf(start: Expression): Option[ControlStructure] = {
    var current: Expression = start
    var steps = 0
    var found: Option[ControlStructure] = None
    while (steps < 5 && found.isEmpty) {
      steps += 1
      scala.util.Try(current.astParent).toOption match {
        case Some(cs: ControlStructure) if cs.controlStructureType == "IF" => found = Some(cs)
        case Some(c: Call) if Set("<operator>.logicalAnd", "<operator>.logicalOr", "<operator>.logicalNot").contains(c.name) =>
          current = c
        case _ => steps = 5
      }
    }
    found
  }

  def ownBodyValidatesParams(m: Method): Set[Int] =
    m.parameter.l.filter { p =>
      val comparisons = m.ast.isCall.filter { c =>
        COMPARISON_OPS.contains(c.name) && c.argument.l.exists { case i: Identifier => i.name == p.name; case _ => false }
      }.l
      val realGuards = comparisons.collect {
        case cmp if enclosingIf(cmp).exists { ifCs =>
              ifCs.whenTrue.ast.isReturn.nonEmpty || ifCs.whenFalse.ast.isReturn.nonEmpty ||
                ifCs.whenTrue.ast.isCall.name(ABORT_LIKE_NAMES.toSeq*).nonEmpty ||
                ifCs.whenFalse.ast.isCall.name(ABORT_LIKE_NAMES.toSeq*).nonEmpty
            } =>
          cmp
      }
      if (realGuards.isEmpty) false
      else {
        val guardNodeIds = realGuards.map(_.id()).toSet
        val guardIdentIds = realGuards.flatMap(_.argument.l.collect { case i: Identifier => i.id() }).toSet
        val nonGuardUses = m.ast.isIdentifier.name(p.name).l.filterNot(i => guardIdentIds.contains(i.id()))
        nonGuardUses.nonEmpty && nonGuardUses.forall(use => ReachabilityWithInvariant.establishedOnAllPathsWithFallback(use, guardNodeIds))
      }
    }.map(_.index).toSet
}

object FunctionSummaryCpgPass {
  def run(cpg: Cpg): Unit = {
    val order = FunctionSummaryGraph.processingOrder(cpg)
    val methodById: Map[Long, Method] = cpg.method.l.map(m => m.id() -> m).toMap

    order.foreach { scc =>
      if (FunctionSummaryGraph.isNonTrivial(cpg, scc)) {
        scc.foreach { id =>
          methodById.get(id).foreach(m => FunctionSummaryResults.store(id, FunctionSummary.conservativeDefault(m, "scc-cycle")))
        }
      } else {
        scc.headOption.flatMap(methodById.get).foreach { m =>
          FunctionSummaryResults.store(m.id(), computeFor(m))
        }
      }
    }
  }

  private def computeFor(m: Method): FunctionSummary = {
    val ownTaintedNames      = FunctionSummaryBody.ownBodyTaintedNames(m)
    val returnExprs          = m.methodReturn.toReturn.astChildren.l.collect { case e: Expression => e }
    val assignedReturnNames  = returnExprs.collect { case i: Identifier => i.name }.toSet

    def callFeedsReturn(call: Call): Boolean =
      returnExprs.exists(_.id() == call.id()) ||
        (scala.util.Try(call.astParent).toOption match {
          case Some(assign: Call) if assign.name == "<operator>.assignment" =>
            assign.argument.l.headOption.collect { case i: Identifier => i.name }.exists(assignedReturnNames.contains)
          case _ => false
        })

    val directReturnTainted   = returnExprs.exists { case i: Identifier => ownTaintedNames.contains(i.name); case _ => false }
    val directTaintedOutParams = m.parameter.l.filter(p => ownTaintedNames.contains(p.name)).map(_.index).toSet
    val directFreesParams     = FunctionSummaryBody.ownBodyFreesParams(m)
    val directWritesParams    = FunctionSummaryBody.ownBodyWritesParams(m)
    val directValidatesParams = FunctionSummaryBody.ownBodyValidatesParams(m)
    val directAllocates       = FunctionSummaryBody.directAllocatesNonZeroing(m, returnExprs, assignedReturnNames)
    val directReturnsStack    = FunctionSummaryBody.ownBodyReturnsStackAddress(m, returnExprs, assignedReturnNames)
    val directAllocKind       = FunctionSummaryBody.ownBodyAllocKind(m, returnExprs, assignedReturnNames)
    val directFreeKind        = FunctionSummaryBody.ownBodyFreeKind(m)
    val directIsNoReturn      = FunctionSummaryBody.ownBodyIsNoReturn(m)

    val directPassThroughParams = m.parameter.l.filter { p =>
      returnExprs.exists { case i: Identifier => i.name == p.name; case _ => false }
    }.map(_.index).toSet

    val calleeSites = m.ast.isCall.filter(c => !c.name.startsWith("<operator>") || c.name == "<operator>.pointerCall").l

    var returnTainted          = directReturnTainted
    var allocates              = directAllocates
    var taintedOutParams       = directTaintedOutParams
    var freesParams            = directFreesParams
    var writesParams           = directWritesParams
    var validatesParams        = directValidatesParams
    var taintPassThroughParams = directPassThroughParams
    var returnsStack           = directReturnsStack
    var allocKind              = directAllocKind
    var freeKind               = directFreeKind
    var sawUnresolvedCall      = false
    var sawMultiRealCandidate  = false
    var anyCalleeIncomplete    = false

    calleeSites.foreach { call =>
      val realCandidates = CheckerCommon.resolvedCallees(call).filterNot(_.isExternal)
      if (realCandidates.isEmpty) {
        val isModeledName = FunctionSummaryBody.MODELED_EXTERNAL_NAMES.contains(call.name)
        val touchesOwnParam = call.argument.l.exists { case i: Identifier => m.parameter.l.exists(_.name == i.name); case _ => false }
        if (!isModeledName && (callFeedsReturn(call) || touchesOwnParam)) sawUnresolvedCall = true
      } else {
        if (realCandidates.size > 1) sawMultiRealCandidate = true
        val calleeSummary = FunctionSummaryQueryApi.summaryAtCallSite(call)
        if (!calleeSummary.complete) anyCalleeIncomplete = true

        val args         = call.argument.l
        val feedsReturn  = callFeedsReturn(call)

        if (feedsReturn && calleeSummary.returnTainted) returnTainted = true
        if (feedsReturn && calleeSummary.allocatesNonZeroing) allocates = true
        if (feedsReturn && calleeSummary.returnsStackAddress) returnsStack = true
        if (feedsReturn && allocKind.isEmpty) allocKind = calleeSummary.allocKind
        if (feedsReturn && calleeSummary.taintPassThroughParams.nonEmpty) {
          val conditionallyTainted = args.exists {
            case i: Identifier => calleeSummary.taintPassThroughParams.contains(i.argumentIndex) && ownTaintedNames.contains(i.name)
            case _             => false
          }
          if (conditionallyTainted) returnTainted = true
          if (feedsReturn) {
            args.foreach {
              case i: Identifier if calleeSummary.taintPassThroughParams.contains(i.argumentIndex) =>
                m.parameter.l.find(_.name == i.name).foreach(op => taintPassThroughParams += op.index)
              case _ => ()
            }
          }
        }

        args.foreach {
          case argIdent: Identifier =>
            m.parameter.l.find(_.name == argIdent.name).foreach { ownParam =>
              val pos = argIdent.argumentIndex
              if (calleeSummary.taintedOutParams.contains(pos)) taintedOutParams += ownParam.index
              if (calleeSummary.freesParams.contains(pos)) freesParams += ownParam.index
              if (calleeSummary.writesParams.contains(pos)) writesParams += ownParam.index
              if (calleeSummary.validatesParams.contains(pos) && calleeSummary.complete) validatesParams += ownParam.index
              if (!freeKind.contains(ownParam.index)) calleeSummary.freeKind.get(pos).foreach(k => freeKind += (ownParam.index -> k))
            }
          case _ => ()
        }
      }
    }

    val complete = !sawUnresolvedCall && !sawMultiRealCandidate && !anyCalleeIncomplete
    val reason =
      if (complete) "ok"
      else if (sawUnresolvedCall) "external-callee"
      else if (sawMultiRealCandidate) "overapprox-callee"
      else "callee-incomplete"

    FunctionSummary(
      methodId = m.id(),
      returnTainted = returnTainted,
      taintedOutParams = taintedOutParams,
      taintPassThroughParams = taintPassThroughParams,
      allocatesNonZeroing = allocates,
      freesParams = freesParams,
      writesParams = writesParams,
      validatesParams = validatesParams,
      returnsStackAddress = returnsStack,
      allocKind = allocKind,
      freeKind = freeKind,
      isNoReturn = directIsNoReturn,
      complete = complete,
      completenessReason = reason
    )
  }
}
