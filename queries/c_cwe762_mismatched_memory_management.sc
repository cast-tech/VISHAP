// CWE-762: mismatched memory management routines (allocated with one family,
import io.shiftleft.codepropertygraph.generated.nodes.{Call, Expression, Identifier, Method, MethodRef}
import CheckerCommon._
import CheckerDSL._

val emitter = new Emitter("__VISHAP_OUT_FILE__")

def emitFinding(sourceFile: String, sourceLine: Int, sinkNode: Call, sinkMethod: Method, summary: String): Unit = {
  val sourceStep = FlowStep(sourceFile, sourceLine, sourceLine, sourceLine, sinkMethod.name, "")
  val sinkStep = FlowStep.ofWidened(sinkNode, sinkMethod)
  emitter.emit(Medium, sourceStep, sinkStep, List(sinkStep), Some(summary))
}

def releasesVar(deallocName: String, varUses: List[Identifier]): Boolean = {
  val deallocSink = cpg.call.name(deallocName).argument
  deallocSink.reachableByFlows(varUses).l.nonEmpty
}

def actualReleaseCallViaDataflow(deallocName: String, varUses: List[Identifier]): Option[Call] = {
  val deallocSink = cpg.call.name(deallocName).argument
  deallocSink.reachableByFlows(varUses).l.flatMap(_.elements.lastOption)
    .collect { case e: Expression => e }
    .flatMap(_.inCall.filter(_.name == deallocName).l)
    .sortBy(_.lineNumber.getOrElse(Int.MaxValue)).headOption
}

import PointsToQueryApi._
new PointsToCpgPass(cpg).createAndApply()

def unwrapCast(e: Expression): Expression = e match {
  case c: Call if c.name == "<operator>.cast" && c.argument.l.size == 2 => unwrapCast(c.argument(2))
  case other => other
}

def isCallerArgAllocatedBy(allocNames: List[String])(callerArg: Expression): Boolean = callerArg match {
  case i: Identifier =>
    i.method.ast.isCall.name("<operator>.assignment").l
      .filter(_.argument.l.headOption.exists { case a: Identifier => a.name == i.name; case _ => false })
      .filter(_.lineNumber.getOrElse(Int.MaxValue) < i.lineNumber.getOrElse(Int.MinValue))
      .sortBy(_.lineNumber.getOrElse(Int.MaxValue))
      .lastOption
      .exists(_.argument.l.drop(1).headOption.exists { arg =>
        unwrapCast(arg) match {
          case c: Call => allocNames.contains(c.name)
          case _ => false
        }
      })
  case _ => false
}

def addressOfMismatch(allocNames: List[String], allocLabel: String, deallocName: String, deallocLabel: String): Unit =
  cpg.method.l.foreach { callee =>
    PointsToTaintRelay.relayedTaintFromCallerAddressOf(callee)(isCallerArgAllocatedBy(allocNames)).foreach {
      case relayedIdent: Identifier if releasesVar(deallocName, callee.ast.isIdentifier.name(relayedIdent.name).l) =>
        callee.ast.isCall.name(deallocName).l
          .find(_.argument.l.exists { case i: Identifier => i.name == relayedIdent.name; case _ => false })
          .foreach { rel =>
            val summary = s"'${relayedIdent.name}' received via address-of a value allocated via $allocLabel in the caller, released via $deallocLabel at line ${rel.lineNumber.getOrElse(-1)} (mismatched routine)"
            emitFinding(callee.file.name.headOption.getOrElse("?"), relayedIdent.lineNumber.getOrElse(-1), rel, callee, summary)
          }
      case _ => ()
    }
  }

def namespacePrefix(m: Method): Option[String] = {
  val fn = m.fullName
  val dotIdx = fn.indexOf('.')
  if (dotIdx >= 0) Some(fn.substring(0, dotIdx)) else None
}

def pointerCallTarget(call: Call): Option[Method] =
  call.receiver.l.collectFirst { case i: Identifier => i }.flatMap { ptrIdent =>
    val m = ptrIdent.method
    val callLine = call.lineNumber.getOrElse(Int.MaxValue)
    m.ast.isCall.name("<operator>.assignment").l
      .filter(_.argument.l.headOption.exists { case t: Identifier => t.name == ptrIdent.name; case _ => false })
      .filter(_.lineNumber.getOrElse(Int.MaxValue) < callLine)
      .sortBy(_.lineNumber.getOrElse(Int.MaxValue))
      .lastOption
      .flatMap(_.argument.l.drop(1).headOption.collect { case mr: MethodRef => mr.methodFullName })
      .flatMap(fullName => cpg.method.filter(_.fullName == fullName).filterNot(_.isExternal).headOption)
  }

def internalCallees(call: Call): List[Method] = {
  if (call.name == "<operator>.pointerCall") pointerCallTarget(call).toList
  else {
  val direct = call.callee.l.filterNot(_.isExternal)
  if (direct.nonEmpty) direct
  else {
    val callFile = call.file.name.headOption
    val sameFile = cpg.method.name(call.name).filterNot(_.isExternal).filter(_.file.name.headOption == callFile).l
    if (sameFile.nonEmpty) sameFile
    else {
      val callNs = namespacePrefix(call.method)
      val candidates = callNs.map(ns => cpg.method.name(call.name).filterNot(_.isExternal).filter(namespacePrefix(_).contains(ns)).l).getOrElse(Nil)
      if (candidates.size == 1) candidates else Nil
    }
  }
  }
}

val releasedTransitivelyMemo = scala.collection.mutable.Map.empty[(Long, String, String), Option[Call]]
def releasedTransitively(m: Method, varName: String, deallocName: String, varUses: List[Identifier], depth: Int): Option[Call] =
  if (depth > 4) None
  else releasedTransitivelyMemo.getOrElseUpdate((m.id(), varName, deallocName), {
    val direct = varUses.flatMap(_.inCall.l).filter(_.name == deallocName).sortBy(_.lineNumber.getOrElse(Int.MaxValue)).headOption
    direct.orElse {
      val passedToCalls = varUses.flatMap(_.inCall.l).filter(c => c.name != deallocName && (!c.name.startsWith("<operator>") || c.name == "<operator>.pointerCall")).l
      passedToCalls.sortBy(_.lineNumber.getOrElse(Int.MaxValue)).flatMap { call =>
        val args = call.argument.l
        val ourIds = varUses.map(_.id()).toSet
        val argIndexOpt = args.find(a => ourIds.contains(a.id())).map(_.argumentIndex)
        argIndexOpt.toList.flatMap { idx =>
          (internalCallees(call) ++ resolvedVirtualCallee(call)).flatMap { callee =>
            callee.parameter.index(idx).l.flatMap { p =>
              val calleeUses = callee.ast.isIdentifier.name(p.name).l
              if (releasesVar(deallocName, calleeUses))
                calleeUses.flatMap(_.inCall.l).filter(_.name == deallocName)
                  .sortBy(_.lineNumber.getOrElse(Int.MaxValue)).headOption
                  .orElse(actualReleaseCallViaDataflow(deallocName, calleeUses))
              else releasedTransitively(callee, p.name, deallocName, calleeUses, depth + 1)
            }
          }
        }
      }.headOption
    }
  })

def returnRelayAllocCalls(allocNames: List[String]): List[(Call, Call)] =
  cpg.call.name("<operator>.assignment").l.flatMap { a =>
    a.argument.l.drop(1).headOption.collect { case rhsCall: Call if !rhsCall.name.startsWith("<operator>") => rhsCall }.toList.flatMap { rhsCall =>
      internalCallees(rhsCall).flatMap { callee =>
        val returnedNames = callee.ast.isReturn.astChildren.isIdentifier.name.l.distinct
        returnedNames.flatMap { rn =>
          callee.ast.isCall.name(allocNames: _*).l.filter(_.inAssignment.target.isIdentifier.name.l.contains(rn))
        }
      }.map(allocCall => (a, allocCall))
    }
  }

def returnRelayMismatch(allocNames: List[String], allocLabel: String, deallocName: String, deallocLabel: String): Unit =
  returnRelayAllocCalls(allocNames).foreach { case (assignCall, allocCall) =>
    assignCall.argument.l.headOption.collect { case i: Identifier => i.name }.foreach { varName =>
      val m = assignCall.method
      val assignLine = assignCall.lineNumber.getOrElse(Int.MinValue)
      val sameVarUses = m.ast.isIdentifier.name(varName).l.filter(_.lineNumber.getOrElse(Int.MinValue) > assignLine)
      releasedTransitively(m, varName, deallocName, sameVarUses, depth = 0).foreach { rel =>
        val summary = s"'$varName' allocated via $allocLabel at line ${allocCall.lineNumber.getOrElse(-1)} (via a callee's own return value, received at line $assignLine), released via $deallocLabel at line ${rel.lineNumber.getOrElse(-1)} (mismatched routine)"
        emitFinding(assignCall.file.name.headOption.getOrElse("?"), assignLine, rel, m, summary)
      }
    }
  }

def returnRelayArrayFormMismatch(): Unit =
  returnRelayAllocCalls(List("<operator>.new")).foreach { case (assignCall, allocCall) =>
    assignCall.argument.l.headOption.collect { case i: Identifier => i.name }.foreach { varName =>
      val m = assignCall.method
      val assignLine = assignCall.lineNumber.getOrElse(Int.MinValue)
      val allocIsArray = isArrayNew(allocCall)
      val sameVarUses = m.ast.isIdentifier.name(varName).l.filter(_.lineNumber.getOrElse(Int.MinValue) > assignLine)
      releasedTransitively(m, varName, "<operator>.delete", sameVarUses, depth = 0)
        .filter(_.name == "<operator>.delete")
        .foreach { rel =>
        val relIsArray = isArrayDelete(rel)
        if (relIsArray != allocIsArray) {
          val allocLabel = if (allocIsArray) "new[]" else "new"
          val relLabel = if (relIsArray) "delete[]" else "delete"
          val summary = s"'$varName' allocated via $allocLabel at line ${allocCall.lineNumber.getOrElse(-1)} (via a callee's own return value, received at line $assignLine), released via $relLabel at line ${rel.lineNumber.getOrElse(-1)} (array/scalar mismatch, cross-function)"
          emitFinding(assignCall.file.name.headOption.getOrElse("?"), assignLine, rel, m, summary)
        }
      }
    }
  }

def mismatchCase(allocNames: List[String], allocLabel: String, deallocName: String, deallocLabel: String): Unit = {
  val allocSites = cpg.call.name(allocNames: _*).l
  allocSites.foreach { alloc =>
    val targetIdents = alloc.inAssignment.target.isIdentifier.name.l
    if (targetIdents.nonEmpty) {
      val varName = targetIdents.head
      val m = alloc.method
      val allocLine = alloc.lineNumber.getOrElse(Int.MinValue)
      val sameVarUses = m.ast.isIdentifier.name(varName).l.filter(_.lineNumber.getOrElse(Int.MinValue) > allocLine)

      releasedTransitively(m, varName, deallocName, sameVarUses, depth = 0).foreach { rel =>
        val summary = s"'$varName' allocated via $allocLabel at line $allocLine, released via $deallocLabel at line ${rel.lineNumber.getOrElse(-1)} (mismatched routine)"
        emitFinding(alloc.file.name.headOption.getOrElse("?"), allocLine, rel, m, summary)
      }
    }
  }
}

mismatchCase(List("malloc", "calloc", "realloc", "strdup", "wcsdup"), "malloc/calloc/realloc/strdup", "<operator>.delete", "delete")
mismatchCase(List("<operator>.new"), "new", "free", "free()")

FunctionSummaryCpgPass.run(cpg)

def functionSummaryMismatch(allocKindWanted: String, allocLabel: String, deallocKindWanted: String, deallocLabel: String): Unit = {
  val freeFamilyNamesLocal = Set("free", "kfree", "g_free", "av_free", "Free", "HeapFree")
  val deleteNameLocal = "<operator>.delete"
  def directReleaseKind(c: Call): Option[String] =
    if (c.name == deleteNameLocal) Some("delete")
    else if (freeFamilyNamesLocal.contains(c.name)) Some("free-family")
    else None

  cpg.method.l.filterNot(_.name == "<global>").foreach { m =>
    m.ast.isCall.filter(_.name == "<operator>.assignment").l.foreach { assign =>
      assign.argument.l match {
        case List(lhs: Identifier, rhs: Call) if FunctionSummaryQueryApi.summaryAtCallSite(rhs).allocKind.contains(allocKindWanted) =>
          val assignLine = assign.lineNumber.getOrElse(-1)
          val laterCalls = m.ast.isCall.l.filter(_.lineNumber.getOrElse(-1) >= assignLine)

          val directHit = laterCalls
            .filter(_.argument.l.headOption.exists { case i: Identifier => i.name == lhs.name; case _ => false })
            .flatMap(c => directReleaseKind(c).filter(_ == deallocKindWanted).map(_ => c))
            .headOption
          directHit match {
            case Some(releaseCall) =>
              val summary = s"'${lhs.name}' allocated via $allocLabel (possibly through a wrapper) at line $assignLine, released via $deallocLabel at line ${releaseCall.lineNumber.getOrElse(-1)} (mismatched routine)"
              emitFinding(m.file.name.headOption.getOrElse("?"), assignLine, releaseCall, m, summary)
            case None =>
              laterCalls.filterNot(_.name.startsWith("<operator>")).foreach { call =>
                call.argument.l.collectFirst { case i: Identifier if i.name == lhs.name => i }.foreach { argIdent =>
                  val pos = argIdent.argumentIndex
                  if (FunctionSummaryQueryApi.summaryAtCallSite(call).freeKind.get(pos).contains(deallocKindWanted)) {
                    val summary = s"'${lhs.name}' allocated via $allocLabel (possibly through a wrapper) at line $assignLine, released via $deallocLabel through a call to '${call.name}' at line ${call.lineNumber.getOrElse(-1)} (mismatched routine, resolved via cross-function summary)"
                    emitFinding(m.file.name.headOption.getOrElse("?"), assignLine, call, m, summary)
                  }
                }
              }
          }
        case _ => ()
      }
    }
  }
}

functionSummaryMismatch("malloc-family", "malloc/calloc/realloc/strdup/wcsdup", "delete", "delete")
functionSummaryMismatch("new", "new", "free-family", "free()")
mismatchCase(List("zmalloc"), "zmalloc", "free", "free()")
mismatchCase(List("wmem_alloc", "wmem_new", "wmem_alloc0"), "wmem_alloc/wmem_new", "g_free", "g_free()")
mismatchCase(List("curl_maprintf"), "curl_maprintf", "tool_safefree", "tool_safefree()")
mismatchCase(List("sqlite3DbMallocRawNN", "sqlite3DbMallocRaw", "sqlite3DbMallocZero", "sqlite3DbStrDup", "sqlite3DbStrNDup"), "sqlite3DbMalloc*", "sqlite3_free", "sqlite3_free()")
mismatchCase(List("g_try_malloc", "g_malloc", "g_malloc0"), "g_malloc family", "free", "free()")
mismatchCase(List("xmlGetProp"), "xmlGetProp", "free", "free()")
mismatchCase(List("sc_file_new"), "sc_file_new", "free", "free()")

returnRelayMismatch(List("malloc", "calloc", "realloc", "strdup", "wcsdup"), "malloc/calloc/realloc/strdup", "<operator>.delete", "delete")
returnRelayMismatch(List("<operator>.new"), "new", "free", "free()")
returnRelayMismatch(List("zmalloc"), "zmalloc", "free", "free()")
returnRelayMismatch(List("wmem_alloc", "wmem_new", "wmem_alloc0"), "wmem_alloc/wmem_new", "g_free", "g_free()")
returnRelayMismatch(List("curl_maprintf"), "curl_maprintf", "tool_safefree", "tool_safefree()")
returnRelayMismatch(List("sqlite3DbMallocRawNN", "sqlite3DbMallocRaw", "sqlite3DbMallocZero", "sqlite3DbStrDup", "sqlite3DbStrNDup"), "sqlite3DbMalloc*", "sqlite3_free", "sqlite3_free()")
returnRelayMismatch(List("g_try_malloc", "g_malloc", "g_malloc0"), "g_malloc family", "free", "free()")
returnRelayMismatch(List("xmlGetProp"), "xmlGetProp", "free", "free()")
returnRelayMismatch(List("sc_file_new"), "sc_file_new", "free", "free()")

addressOfMismatch(List("sc_file_new"), "sc_file_new", "free", "free()")
addressOfMismatch(List("malloc", "calloc", "realloc", "strdup", "wcsdup"), "malloc/calloc/realloc/strdup", "<operator>.delete", "delete")
addressOfMismatch(List("<operator>.new"), "new", "free", "free()")
addressOfMismatch(List("zmalloc"), "zmalloc", "free", "free()")
addressOfMismatch(List("wmem_alloc", "wmem_new", "wmem_alloc0"), "wmem_alloc/wmem_new", "g_free", "g_free()")
addressOfMismatch(List("curl_maprintf"), "curl_maprintf", "tool_safefree", "tool_safefree()")
addressOfMismatch(List("sqlite3DbMallocRawNN", "sqlite3DbMallocRaw", "sqlite3DbMallocZero", "sqlite3DbStrDup", "sqlite3DbStrNDup"), "sqlite3DbMalloc*", "sqlite3_free", "sqlite3_free()")
addressOfMismatch(List("g_try_malloc", "g_malloc", "g_malloc0"), "g_malloc family", "free", "free()")
addressOfMismatch(List("xmlGetProp"), "xmlGetProp", "free", "free()")

def allocatesReferenceParam(callee: Method, idx: Int, allocNames: List[String]): Boolean = {
  val param = callee.parameter.index(idx).l
  param.nonEmpty && param.head.typeFullName.endsWith("&") && {
    val paramName = param.head.name
    callee.ast.isCall.name(allocNames: _*).l.exists(_.inAssignment.target.isIdentifier.name.l.contains(paramName))
  }
}

def refParamMismatch(allocNames: List[String], allocLabel: String, deallocName: String, deallocLabel: String): Unit =
  cpg.call.l.foreach { call =>
    call.argument.l.collectFirst {
      case argIdent: Identifier if (resolvedCallees(call) ++ resolvedVirtualCallee(call)).exists(callee => allocatesReferenceParam(callee, argIdent.argumentIndex, allocNames)) => argIdent
    }.foreach { argIdent =>
      val varName = argIdent.name
      val m = call.method
      val callLine = call.lineNumber.getOrElse(Int.MinValue)
      val mismatch = m.ast.isIdentifier.name(varName).l
        .filter(_.lineNumber.getOrElse(Int.MinValue) > callLine)
        .flatMap(_.inCall.l).filter(_.name == deallocName)
        .sortBy(_.lineNumber.getOrElse(Int.MaxValue)).headOption
      mismatch.foreach { rel =>
        val summary = s"'$varName' allocated via $allocLabel inside ${call.name}() via its own C++ reference parameter at line $callLine, released via $deallocLabel at line ${rel.lineNumber.getOrElse(-1)} (mismatched routine)"
        emitFinding(call.file.name.headOption.getOrElse("?"), callLine, rel, m, summary)
      }
    }
  }

refParamMismatch(List("malloc", "calloc", "realloc", "strdup", "wcsdup"), "malloc/calloc/realloc/strdup", "<operator>.delete", "delete")
refParamMismatch(List("<operator>.new"), "new", "free", "free()")
refParamMismatch(List("zmalloc"), "zmalloc", "free", "free()")
refParamMismatch(List("wmem_alloc", "wmem_new", "wmem_alloc0"), "wmem_alloc/wmem_new", "g_free", "g_free()")
refParamMismatch(List("curl_maprintf"), "curl_maprintf", "tool_safefree", "tool_safefree()")
refParamMismatch(List("sqlite3DbMallocRawNN", "sqlite3DbMallocRaw", "sqlite3DbMallocZero", "sqlite3DbStrDup", "sqlite3DbStrNDup"), "sqlite3DbMalloc*", "sqlite3_free", "sqlite3_free()")
refParamMismatch(List("g_try_malloc", "g_malloc", "g_malloc0"), "g_malloc family", "free", "free()")
refParamMismatch(List("xmlGetProp"), "xmlGetProp", "free", "free()")

def isArrayNew(c: Call): Boolean = c.code.contains("[")
def isArrayDelete(c: Call): Boolean = c.code.replaceAll("\\s+", "").contains("[]")

def arrayFormMismatches(): Unit = cpg.call.name("<operator>.new").l.foreach { alloc =>
  val targetIdents = alloc.inAssignment.target.isIdentifier.name.l
  if (targetIdents.nonEmpty) {
    val varName = targetIdents.head
    val m = alloc.method
    val allocLine = alloc.lineNumber.getOrElse(Int.MinValue)
    val allocIsArray = isArrayNew(alloc)
    val sameVarUses = m.ast.isIdentifier.name(varName).l.filter(_.lineNumber.getOrElse(Int.MinValue) > allocLine)

    val mismatch = sameVarUses.flatMap(_.inCall.l)
      .filter(c => c.name == "<operator>.delete" && isArrayDelete(c) != allocIsArray)
      .sortBy(_.lineNumber.getOrElse(Int.MaxValue)).headOption

    mismatch.foreach { rel =>
      val allocLabel = if (allocIsArray) "new[]" else "new"
      val relLabel = if (isArrayDelete(rel)) "delete[]" else "delete"
      val summary = s"'$varName' allocated via $allocLabel at line $allocLine, released via $relLabel at line ${rel.lineNumber.getOrElse(-1)} (array/scalar mismatch)"
      emitFinding(alloc.file.name.headOption.getOrElse("?"), allocLine, rel, m, summary)
    }
  }
}

def arrayFormMismatchTransitive(): Unit = cpg.call.name("<operator>.new").l.foreach { alloc =>
  val targetIdents = alloc.inAssignment.target.isIdentifier.name.l
  if (targetIdents.nonEmpty) {
    val varName = targetIdents.head
    val m = alloc.method
    val allocLine = alloc.lineNumber.getOrElse(Int.MinValue)
    val allocIsArray = isArrayNew(alloc)
    val sameVarUses = m.ast.isIdentifier.name(varName).l.filter(_.lineNumber.getOrElse(Int.MinValue) > allocLine)

    releasedTransitively(m, varName, "<operator>.delete", sameVarUses, depth = 0)
      .filter(_.name == "<operator>.delete")
      .foreach { rel =>
      val relIsArray = isArrayDelete(rel)
      if (relIsArray != allocIsArray) {
        val allocLabel = if (allocIsArray) "new[]" else "new"
        val relLabel = if (relIsArray) "delete[]" else "delete"
        val summary = s"'$varName' allocated via $allocLabel at line $allocLine, released via $relLabel at line ${rel.lineNumber.getOrElse(-1)} (array/scalar mismatch, cross-function)"
        emitFinding(alloc.file.name.headOption.getOrElse("?"), allocLine, rel, m, summary)
      }
    }
  }
}

def refParamAllocatesArray(callee: Method, idx: Int): Option[Boolean] = {
  val param = callee.parameter.index(idx).l
  if (param.isEmpty || !param.head.typeFullName.endsWith("&")) None
  else {
    val paramName = param.head.name
    callee.ast.isCall.name("<operator>.new").l
      .find(_.inAssignment.target.isIdentifier.name.l.contains(paramName))
      .map(isArrayNew)
  }
}

def arrayFormMismatchesRefParam(): Unit = cpg.call.l.foreach { call =>
  val calleesForCall = resolvedCallees(call) ++ resolvedVirtualCallee(call)
  call.argument.l.collectFirst {
    case argIdent: Identifier if calleesForCall.flatMap(callee => refParamAllocatesArray(callee, argIdent.argumentIndex)).nonEmpty =>
      (argIdent, calleesForCall.flatMap(callee => refParamAllocatesArray(callee, argIdent.argumentIndex)).head)
  }.foreach { case (argIdent, allocIsArray) =>
    val varName = argIdent.name
    val m = call.method
    val callLine = call.lineNumber.getOrElse(Int.MinValue)
    val mismatch = m.ast.isIdentifier.name(varName).l
      .filter(_.lineNumber.getOrElse(Int.MinValue) > callLine)
      .flatMap(_.inCall.l)
      .filter(c => c.name == "<operator>.delete" && isArrayDelete(c) != allocIsArray)
      .sortBy(_.lineNumber.getOrElse(Int.MaxValue)).headOption
    mismatch.foreach { rel =>
      val allocLabel = if (allocIsArray) "new[]" else "new"
      val relLabel = if (isArrayDelete(rel)) "delete[]" else "delete"
      val summary = s"'$varName' allocated via $allocLabel inside ${call.name}() via its own C++ reference parameter at line $callLine, released via $relLabel at line ${rel.lineNumber.getOrElse(-1)} (array/scalar mismatch)"
      emitFinding(call.file.name.headOption.getOrElse("?"), callLine, rel, m, summary)
    }
  }
}

lazy val globalReadersByNameType: Map[(String, String), List[(Method, String)]] =
  cpg.call.name("<operator>.assignment").l.flatMap { a2 =>
    a2.argument.l.drop(1).headOption.collect { case i: Identifier if i.code.startsWith("<global> ") => i }.flatMap { globalIdent =>
      a2.argument.l.headOption.collect { case ri: Identifier => ri.name }.map { readerVarName =>
        ((globalIdent.name, globalIdent.typeFullName), (a2.method, readerVarName))
      }
    }
  }.groupBy(_._1).view.mapValues(_.map(_._2)).toMap

def globalRelayMismatch(allocNames: List[String], allocLabel: String, deallocName: String, deallocLabel: String): Unit =
  cpg.call.name("<operator>.assignment").l.foreach { a =>
    val lhsGlobalOpt = a.argument.l.headOption.collect { case i: Identifier if i.code.startsWith("<global> ") => i }
    val rhsIdentOpt = a.argument.l.drop(1).headOption.collect { case i: Identifier => i }
    (lhsGlobalOpt, rhsIdentOpt) match {
      case (Some(globalIdent), Some(rhsIdent)) =>
        val writerMethod = a.method
        val allocatedByThisFamily = writerMethod.ast.isCall.name(allocNames: _*).l.exists { alloc =>
          alloc.inAssignment.target.isIdentifier.name.l.contains(rhsIdent.name) &&
            alloc.lineNumber.getOrElse(Int.MaxValue) <= a.lineNumber.getOrElse(Int.MinValue)
        }
        if (allocatedByThisFamily) {
          val writerNs = namespacePrefix(writerMethod)
          globalReadersByNameType.getOrElse((globalIdent.name, globalIdent.typeFullName), Nil).foreach {
            case (m2, readerVarName) =>
              if (namespacePrefix(m2) == writerNs) {
                m2.ast.isCall.name(deallocName).l
                  .find(_.argument.l.exists { case i: Identifier => i.name == readerVarName; case _ => false })
                  .foreach { rel =>
                    val summary = s"'$readerVarName' received via global variable '${globalIdent.name}' a value allocated via $allocLabel in a different function, released via $deallocLabel at line ${rel.lineNumber.getOrElse(-1)} (mismatched routine)"
                    emitFinding(a.file.name.headOption.getOrElse("?"), rhsIdent.lineNumber.getOrElse(-1), rel, m2, summary)
                  }
              }
          }
        }
      case _ => ()
    }
  }

globalRelayMismatch(List("malloc", "calloc", "realloc", "strdup", "wcsdup"), "malloc/calloc/realloc/strdup", "<operator>.delete", "delete")
globalRelayMismatch(List("<operator>.new"), "new", "free", "free()")
globalRelayMismatch(List("zmalloc"), "zmalloc", "free", "free()")
globalRelayMismatch(List("wmem_alloc", "wmem_new", "wmem_alloc0"), "wmem_alloc/wmem_new", "g_free", "g_free()")
globalRelayMismatch(List("curl_maprintf"), "curl_maprintf", "tool_safefree", "tool_safefree()")
globalRelayMismatch(List("sqlite3DbMallocRawNN", "sqlite3DbMallocRaw", "sqlite3DbMallocZero", "sqlite3DbStrDup", "sqlite3DbStrNDup"), "sqlite3DbMalloc*", "sqlite3_free", "sqlite3_free()")
globalRelayMismatch(List("g_try_malloc", "g_malloc", "g_malloc0"), "g_malloc family", "free", "free()")
globalRelayMismatch(List("xmlGetProp"), "xmlGetProp", "free", "free()")

def ownerTypeFullName(m: Method): Option[String] = {
  val fn = m.fullName
  val lastDot = fn.lastIndexOf('.')
  if (lastDot > 0) Some(fn.substring(0, lastDot)) else None
}

def typedFieldAccessTarget(e: Expression): Option[(String, String)] = e match {
  case fa: Call if fa.name == "<operator>.fieldAccess" || fa.name == "<operator>.indirectFieldAccess" =>
    fa.argument.l match {
      case List(base: Identifier, field) if base.name == "this" =>
        ownerTypeFullName(fa.method).map(typeDeclName => (typeDeclName, field.code))
      case List(base: Identifier, field) =>
        val m = fa.method
        (m.local.name(base.name).typeFullName.l.headOption orElse m.parameter.name(base.name).typeFullName.l.headOption)
          .map(_.replace("*", "").replace("&", "").replaceAll("\\bconst\\b", "").trim)
          .filter(_.nonEmpty)
          .map(baseType => (baseType, field.code))
      case _ => None
    }
  case _ => None
}

def oneHopAllocatorCall(rhsIdent: Identifier, beforeLine: Int): Option[Call] = {
  val m = rhsIdent.method
  m.ast.isCall.name("<operator>.assignment").l
    .filter { a =>
      a.argument.l.headOption.exists { case t: Identifier => t.name == rhsIdent.name; case _ => false } &&
        a.lineNumber.getOrElse(Int.MaxValue) < beforeLine
    }
    .sortBy(_.lineNumber.getOrElse(Int.MaxValue))
    .lastOption
    .flatMap(_.argument.l.drop(1).headOption.map(unwrapCast))
    .collect { case c: Call => c }
}
def oneHopAllocatorName(rhsIdent: Identifier, beforeLine: Int): Option[String] = oneHopAllocatorCall(rhsIdent, beforeLine).map(_.name)

lazy val fieldAllocWritesByType: Map[(String, String), List[(String, Call, Method, Int)]] =
  cpg.call.name("<operator>.assignment").l.flatMap { a =>
    val lhsOpt = a.argument.l.headOption
    val rhsOpt = a.argument.l.drop(1).headOption.map(unwrapCast)
    val line = a.lineNumber.getOrElse(-1)
    (lhsOpt, rhsOpt) match {
      case (Some(lhs), Some(rhsCall: Call)) =>
        typedFieldAccessTarget(lhs).map { key => (key, (rhsCall.name, rhsCall, a.method, line)) }
      case (Some(lhs), Some(rhsIdent: Identifier)) =>
        for {
          key <- typedFieldAccessTarget(lhs)
          allocCall <- oneHopAllocatorCall(rhsIdent, line)
        } yield (key, (allocCall.name, allocCall, a.method, line))
      case _ => None
    }
  }.groupBy(_._1).view.mapValues(_.map(_._2)).toMap

lazy val fieldReadCallsByType: Map[(String, String), List[(Method, Call)]] =
  cpg.call.l.flatMap { c =>
    c.argument.l.flatMap(arg => typedFieldAccessTarget(arg).map(key => (key, (c.method, c))))
  }.groupBy(_._1).view.mapValues(_.map(_._2).distinctBy(_._2.id())).toMap

def fieldRelayMismatch(allocNames: List[String], allocLabel: String, deallocName: String, deallocLabel: String): Unit =
  fieldAllocWritesByType.foreach { case (key @ (structType, fieldName), writers) =>
    val matchingWrites = writers.filter { case (callName, _, _, _) => allocNames.contains(callName) }
    if (matchingWrites.nonEmpty) {
      val writeLine = matchingWrites.map(_._4).min
      fieldReadCallsByType.getOrElse(key, Nil).foreach { case (readerMethod, call) =>
        if (call.name == deallocName) {
          val summary = s"'$structType.$fieldName' allocated via $allocLabel at line $writeLine (different function), released via $deallocLabel at line ${call.lineNumber.getOrElse(-1)} (mismatched routine)"
          emitFinding(call.file.name.headOption.getOrElse("?"), writeLine, call, readerMethod, summary)
        }
      }
    }
  }

fieldRelayMismatch(List("malloc", "calloc", "realloc", "strdup", "wcsdup"), "malloc/calloc/realloc/strdup", "<operator>.delete", "delete")
fieldRelayMismatch(List("<operator>.new"), "new", "free", "free()")
fieldRelayMismatch(List("zmalloc"), "zmalloc", "free", "free()")
fieldRelayMismatch(List("wmem_alloc", "wmem_new", "wmem_alloc0"), "wmem_alloc/wmem_new", "g_free", "g_free()")
fieldRelayMismatch(List("curl_maprintf", "curl_free_family_strdup"), "curl_maprintf/findfile (curl_free family)", "tool_safefree", "tool_safefree()")
fieldRelayMismatch(List("sqlite3DbMallocRawNN", "sqlite3DbMallocRaw", "sqlite3DbMallocZero", "sqlite3DbStrDup", "sqlite3DbStrNDup"), "sqlite3DbMalloc*", "sqlite3_free", "sqlite3_free()")
fieldRelayMismatch(List("g_try_malloc", "g_malloc", "g_malloc0"), "g_malloc family", "free", "free()")
fieldRelayMismatch(List("xmlGetProp"), "xmlGetProp", "free", "free()")
fieldRelayMismatch(List("sc_file_new"), "sc_file_new", "free", "free()")

def fieldRelayArrayFormMismatch(): Unit =
  fieldAllocWritesByType.foreach { case (key @ (structType, fieldName), writers) =>
    val newWrites = writers.filter { case (callName, _, _, _) => callName == "<operator>.new" }
    if (newWrites.nonEmpty) {
      fieldReadCallsByType.getOrElse(key, Nil).foreach { case (readerMethod, call) =>
        if (call.name == "<operator>.delete") {
          val relIsArray = isArrayDelete(call)
          val mismatchedWrites = newWrites.filter { case (_, allocCall, _, _) => isArrayNew(allocCall) != relIsArray }
          if (mismatchedWrites.nonEmpty) {
            val (_, repCall, _, writeLine) = mismatchedWrites.minBy(_._4)
            val allocLabel = if (isArrayNew(repCall)) "new[]" else "new"
            val relLabel = if (relIsArray) "delete[]" else "delete"
            val summary = s"'$structType.$fieldName' allocated via $allocLabel at line $writeLine (different function), released via $relLabel at line ${call.lineNumber.getOrElse(-1)} (array/scalar mismatch)"
            emitFinding(call.file.name.headOption.getOrElse("?"), writeLine, call, readerMethod, summary)
          }
        }
      }
    }
  }

fieldRelayArrayFormMismatch()

arrayFormMismatchTransitive()
arrayFormMismatchesRefParam()
returnRelayArrayFormMismatch()

emitter.close()
