// CWE-126: buffer overread (reads past the end of a buffer).
import io.shiftleft.codepropertygraph.generated.nodes.{AstNode, Call, ControlStructure, Expression, FieldIdentifier, Identifier, Literal, MethodRef, Method, TypeDecl}
import CheckerCommon._
import CheckerDSL._

lazy val enumConstantValues: Map[String, Int] = {
  val pairs = cpg.typeDecl.l.filter(t => t.name.startsWith("<enum>") || t.code.trim.matches("(?s)^(typedef\\s+)?enum\\b.*"))
    .flatMap { t =>
      var next: Option[Int] = Some(0)
      t.member.l.sortBy(_.order).map { m =>
        val eq = m.code.indexOf('=')
        val v: Option[Int] = if (eq < 0) next else {
          val rhs = m.code.substring(eq + 1).trim.replaceAll("[uUlL]+$", "")
          scala.util.Try(if (rhs.toLowerCase.startsWith("0x")) Integer.parseInt(rhs.substring(2), 16) else rhs.toInt).toOption
        }
        next = v.map(_ + 1)
        (m.name, v)
      }
    }
  pairs.groupBy(_._1).flatMap { case (n, vs) =>
    val ds = vs.map(_._2).distinct
    if (ds.size == 1 && ds.head.isDefined) Some(n -> ds.head.get) else None
  }
}
def isUnboundIdent(i: Identifier): Boolean = scala.util.Try(i.refsTo.l.isEmpty).getOrElse(false) &&
  !i.code.startsWith("<global>")
def literalIntValue(e: Expression): Option[Int] = e match {
  case lit: Literal =>
    scala.util.Try(lit.code.trim.stripSuffix("L").stripSuffix("U").stripSuffix("u").toInt).toOption
  case i: Identifier if enumConstantValues.contains(i.name) && isUnboundIdent(i) =>
    enumConstantValues.get(i.name)
  case i: Identifier if MacroConstants.valueOf(i.name).isDefined =>
    MacroConstants.valueOf(i.name).map(_.toInt)
  case c: Call if MacroConstants.valueOf(c.name).isDefined =>
    MacroConstants.valueOf(c.name).map(_.toInt)
  case c: Call if c.name == "<operator>.subtraction" =>
    val args = c.argument.l
    if (args.size == 2) for { a <- literalIntValue(args(0)); b <- literalIntValue(args(1)) } yield a - b else None
  case c: Call if c.name == "<operator>.addition" =>
    val args = c.argument.l
    if (args.size == 2) for { a <- literalIntValue(args(0)); b <- literalIntValue(args(1)) } yield a + b else None
  case c: Call if c.name == "<operator>.minus" && c.argument.l.size == 1 =>
    literalIntValue(c.argument(1)).map(v => -v)
  case c: Call if c.name == "<operator>.multiplication" =>
    val args = c.argument.l
    if (args.size == 2) for { a <- literalIntValue(args(0)); b <- literalIntValue(args(1)) } yield a * b else None
  case c: Call if c.name == "<operator>.sizeOf" && c.argument.l.size == 1 =>
    c.argument(1) match {
      case i: Identifier => fixedWidthTypeByteSizes.get(i.name.replaceAll("\\s+", "").toLowerCase)
      case _ => None
    }
  case _ => None
}

lazy val fixedWidthTypeByteSizes: Map[String, Int] = Map(
  "char" -> 1, "unsignedchar" -> 1, "signedchar" -> 1, "uint8_t" -> 1, "int8_t" -> 1,
  "u_char" -> 1, "byte" -> 1, "bool" -> 1, "_Bool" -> 1,
  "short" -> 2, "unsignedshort" -> 2, "uint16_t" -> 2, "int16_t" -> 2,
  "int" -> 4, "unsignedint" -> 4, "uint32_t" -> 4, "int32_t" -> 4, "float" -> 4,
  "uint64_t" -> 8, "int64_t" -> 8, "double" -> 8,
  "wchar_t" -> 4
)

lazy val pointerCallSites: List[Call] = cpg.call.filter(_.name == "<operator>.pointerCall").l

lazy val pointerCallsByTarget: Map[String, List[Call]] =
  pointerCallSites.flatMap { pc =>
    pc.receiver.headOption.collect { case i: Identifier => i.name }.flatMap { ptrName =>
      pc.method.ast.isCall.filter(_.name == "<operator>.assignment").l
        .filter(_.argument.l.headOption.exists { case i: Identifier => i.name == ptrName; case _ => false })
        .sortBy(_.lineNumber.getOrElse(Int.MaxValue))
        .lastOption
        .flatMap(_.argument.l.drop(1).headOption)
        .collect { case mr: MethodRef => mr.methodFullName }
    }.map(t => (t, pc))
  }.groupBy(_._1).view.mapValues(_.map(_._2)).toMap

def virtualCallSitesInto(m: Method): List[Call] = pointerCallsByTarget.getOrElse(m.fullName, Nil)

val addrTargetsByMethod = scala.collection.mutable.Map.empty[Long, Map[String, String]]
def addrTargetsIn(m: Method): Map[String, String] =
  addrTargetsByMethod.getOrElseUpdate(m.id(),
    CapacityResolution.allAssignmentCallsInMethod(m)
      .flatMap(a => a.argument.l.headOption.collect { case i: Identifier => (i.name, a) })
      .groupBy(_._1).toList.flatMap { case (name, xs) =>
        xs.map(_._2).sortBy(_.lineNumber.getOrElse(Int.MaxValue)).lastOption
          .flatMap(_.argument.l.drop(1).headOption)
          .collect {
            case c: Call if c.name == "<operator>.addressOf" && c.argument.l.size == 1 =>
              c.argument(1) match { case i: Identifier => Some(i.name); case _ => None }
          }.flatten.map(t => (name, t))
      }.toMap)
def resolvesAddressOfTarget(identName: String, m: Method): Option[String] = addrTargetsIn(m).get(identName)

def resolvesToParamName(identName: String, m: Method, depth: Int = 0): Option[String] = {
  if (depth > 10) None
  else if (m.parameter.name(identName).nonEmpty) Some(identName)
  else
    CapacityResolution.allAssignmentCallsInMethod(m)
      .filter(_.argument.l.headOption.exists { case i: Identifier => i.name == identName; case _ => false })
      .sortBy(_.lineNumber.getOrElse(Int.MaxValue))
      .lastOption
      .flatMap(_.argument.l.drop(1).headOption.map(unwrapCastLocal))
      .collect { case i: Identifier if i.name != identName => i.name }
      .flatMap(resolvesToParamName(_, m, depth + 1))
}

val callInMemo: scala.collection.mutable.Map[Long, List[Call]] = scala.collection.mutable.Map.empty
def callInCached(m: Method): List[Call] = callInMemo.getOrElseUpdate(m.id(), m.callIn.l)

def aliasNamesFor(identName: String, m: Method): Set[String] =
  addrTargetsIn(m).collect { case (n, t) if t == identName && n != identName => n }.toSet

def assignsIncludingAliases(identName: String, m: Method, beforeLine: Int): List[Call] = {
  val aliases = aliasNamesFor(identName, m)
  CapacityResolution.allAssignmentCallsInMethod(m).filter { a =>
    a.lineNumber.getOrElse(Int.MaxValue) < beforeLine &&
      a.argument.l.headOption.exists {
        case id: Identifier => id.name == identName
        case derefCall: Call if derefCall.name == "<operator>.indirection" && derefCall.argument.l.size == 1 =>
          derefCall.argument(1) match { case i: Identifier => aliases.contains(i.name); case _ => false }
        case _ => false
      }
  }
}

def isUnionType(typeFullName: String): Boolean =
  cpg.typeDecl.filter(_.fullName == typeFullName).code.headOption.exists { c =>
    val stripped = c.replaceFirst("(?s)^\\s*typedef\\s+", "").trim
    stripped.startsWith("union")
  }

def resolvesUnionFieldAlias(fieldAccessCall: Call, m: Method, beforeLine: Int): Option[String] = {
  val args = fieldAccessCall.argument.l
  if (args.size != 2) None
  else (args(0), args(1)) match {
    case (baseIdent: Identifier, fieldId: FieldIdentifier) =>
      val isUnion = m.local.name(baseIdent.name).typeFullName.headOption.exists(isUnionType)
      if (!isUnion) None
      else
        CapacityResolution.allAssignmentCallsInMethod(m)
          .filter { a =>
            a.lineNumber.getOrElse(Int.MaxValue) < beforeLine &&
              (a.argument.l.headOption match {
                case Some(fa: Call) if fa.name == "<operator>.fieldAccess" =>
                  fa.argument.l match {
                    case List(bi: Identifier, fi: FieldIdentifier) => bi.name == baseIdent.name && fi.code != fieldId.code
                    case _ => false
                  }
                case _ => false
              })
          }
          .sortBy(_.lineNumber.getOrElse(Int.MaxValue))
          .lastOption
          .flatMap(_.argument.l.drop(1).headOption)
          .collect { case i: Identifier => i.name }
    case _ => None
  }
}

val declaredArraySizeMemo: scala.collection.mutable.Map[(String, Long, Int), Int] = scala.collection.mutable.Map.empty
val declaredArraySizeMemoNoneAt = scala.collection.mutable.Map.empty[(String, Long, Int), Int]

def declaredArraySize(identName: String, m: Method, beforeLine: Int = Int.MaxValue, depth: Int = 0): Option[Int] = {
  val memoKey = (identName, m.id(), beforeLine)
  declaredArraySizeMemo.get(memoKey) match {
    case cached @ Some(_) => cached
    case None if declaredArraySizeMemoNoneAt.get(memoKey).exists(_ <= depth) => None
    case None => declaredArraySizeUncached(identName, m, beforeLine, depth) match {
      case result @ Some(v) => declaredArraySizeMemo(memoKey) = v; result
      case none => declaredArraySizeMemoNoneAt(memoKey) = depth; none
    }
  }
}

def newArrayCount(rhsCall: Call): Option[Int] = {
  val code = rhsCall.code
  val open = code.indexOf('[')
  val close = code.lastIndexOf(']')
  val folded =
    if (open >= 0 && close > open)
      CapacityResolution.foldConstExpr(code.substring(open + 1, close)).filter(v => v > 0 && v <= Int.MaxValue).map(_.toInt)
    else None
  folded.orElse(rhsCall.ast.isLiteral.code.headOption.flatMap(c => scala.util.Try(c.toInt).toOption))
}

def declaredArraySizeUncached(identName: String, m: Method, beforeLine: Int, depth: Int): Option[Int] = {
  if (depth > 15) None
  else {
  val directCandidates = m.local.name(identName).l
  val directScopedLocal = directCandidates.filter(_.lineNumber.getOrElse(Int.MaxValue) <= beforeLine)
    .sortBy(_.lineNumber.getOrElse(Int.MinValue)).lastOption
    .orElse(directCandidates.headOption)
  val direct = directScopedLocal.map(_.typeFullName).flatMap { t =>
    CapacityResolution.firstArrayDim(t).orElse("""\[(\d+)\]""".r.findFirstMatchIn(t).flatMap(_.group(1).toIntOption))
  }
  direct.orElse {
    val assigns = assignsIncludingAliases(identName, m, beforeLine).sortBy(_.lineNumber.getOrElse(Int.MaxValue))
    assigns.lastOption.flatMap { a =>
      val assignLine = a.lineNumber.getOrElse(Int.MinValue)
      a.argument.l.drop(1).headOption.map(unwrapCastLocal).flatMap {
        case rhsIdent: Identifier =>
          val isReference = (m.local.name(identName).typeFullName.headOption orElse m.parameter.name(identName).typeFullName.headOption).exists(_.endsWith("&"))
          declaredArraySize(rhsIdent.name, m, if (isReference) beforeLine else assignLine, depth + 1)
        case rhsCall: Call if Set("malloc", "alloca", "_alloca", "ALLOCA", "OPENSSL_malloc", "OPENSSL_zalloc", "av_malloc", "av_mallocz").contains(rhsCall.name) =>
          rhsCall.argument.l.headOption
            .orElse(rhsCall.ast.isCall.name("alloca", "_alloca", "ALLOCA").argument(1).headOption)
            .flatMap(literalIntValue)
        case rhsCall: Call if Set("calloc", "OPENSSL_calloc", "av_calloc", "av_malloc_array", "av_mallocz_array").contains(rhsCall.name) && rhsCall.argument.l.size >= 2 =>
          val cargs = rhsCall.argument.l
          for { a1 <- literalIntValue(cargs(0)); a2 <- literalIntValue(cargs(1)) } yield a1 * a2
        case rhsCall: Call if Set("av_memdup", "av_realloc").contains(rhsCall.name) && rhsCall.argument.l.size >= 2 =>
          literalIntValue(rhsCall.argument.l(1))
        case rhsCall: Call if rhsCall.name == "av_realloc_array" && rhsCall.argument.l.size >= 3 =>
          val cargs = rhsCall.argument.l
          for { a1 <- literalIntValue(cargs(1)); a2 <- literalIntValue(cargs(2)) } yield a1 * a2
        case rhsCall: Call if rhsCall.name == "<operator>.new" =>
          for {
            count <- newArrayCount(rhsCall)
            elemTypeName <- rhsCall.ast.isIdentifier.name.headOption
            elemSize <- fixedWidthTypeByteSizes.get(elemTypeName.replaceAll("\\s+", "").toLowerCase)
          } yield count * elemSize
        case derefCall: Call if derefCall.name == "<operator>.indirection" && derefCall.argument.l.size == 1 =>
          derefCall.argument(1) match {
            case ptrIdent: Identifier =>
              resolvesAddressOfTarget(ptrIdent.name, m)
                .flatMap(baseVar => declaredArraySize(baseVar, m, assignLine, depth + 1))
                .orElse {
                  val paramIndexOpt = resolvesToParamName(ptrIdent.name, m).flatMap(pn => m.parameter.name(pn).index.headOption)
                  paramIndexOpt.flatMap { paramIndex =>
                    val callSites = if (totalParameterCount <= adaptiveThreshold) callInCached(m) ++ virtualCallSitesInto(m) ++ virtualDispatchCallSitesInto(m) else callInCached(m)
                    if (callSites.isEmpty) None
                    else {
                      val resolvedPerCallSite = callSites.flatMap { call =>
                        call.argument.l.collectFirst { case e: Expression if e.argumentIndex == paramIndex => e }.flatMap {
                          case addrOf: Call if addrOf.name == "<operator>.addressOf" && addrOf.argument.l.size == 1 =>
                            addrOf.argument(1) match {
                              case callerIdent: Identifier =>
                                declaredArraySizeCrossFn(callerIdent.name, call.method, call.lineNumber.getOrElse(Int.MaxValue), depth + 1)
                              case _ => None
                            }
                          case _ => None
                        }
                      }
                      if (resolvedPerCallSite.size == callSites.size && resolvedPerCallSite.nonEmpty) Some(resolvedPerCallSite.min) else None
                    }
                  }
                }
            case _ => None
          }
        case fieldAccessCall: Call if fieldAccessCall.name == "<operator>.fieldAccess" =>
          resolvesUnionFieldAlias(fieldAccessCall, m, assignLine).flatMap(baseVar => declaredArraySize(baseVar, m, assignLine, depth + 1))
        case _ => None
      }
    }
  }
  }
}
def unwrapCastLocal(e: Expression): Expression = e match {
  case c: Call if c.name == "<operator>.cast" && c.argument.l.size == 2 => c.argument(2)
  case other => other
}

lazy val globalWritesByNameType: Map[(String, String), List[(Method, String, Int)]] =
  cpg.call.filter(_.name == "<operator>.assignment").l.flatMap { a2 =>
    a2.argument.l.headOption.collect { case i: Identifier if i.code.startsWith("<global> ") => i }.flatMap { globalIdent =>
      a2.argument.l.drop(1).headOption.collect { case wi: Identifier => wi }.map { writerRhsIdent =>
        ((globalIdent.name, globalIdent.typeFullName), (a2.method, writerRhsIdent.name, a2.lineNumber.getOrElse(Int.MaxValue)))
      }
    }
  }.groupBy(_._1).view.mapValues(_.map(_._2)).toMap

def globalDeclaredArraySize(identName: String, m: Method, sinkLine: Int, depth: Int): Option[Int] = {
  val assigns = CapacityResolution.allAssignmentCallsInMethod(m).filter { a =>
    a.argument.l.headOption.exists { case i: Identifier => i.name == identName; case _ => false } &&
      a.lineNumber.getOrElse(Int.MaxValue) < sinkLine
  }.sortBy(_.lineNumber.getOrElse(Int.MaxValue))
  assigns.lastOption.flatMap(_.argument.l.drop(1).headOption).collect {
    case gi: Identifier if gi.code.startsWith("<global> ") => gi
  }.flatMap { globalIdent =>
    val writers = globalWritesByNameType.getOrElse((globalIdent.name, globalIdent.typeFullName), Nil)
    if (writers.isEmpty) None
    else {
      val resolvedPerWriter = writers.flatMap { case (writerMethod, writerRhsName, writerLine) =>
        declaredArraySizeCrossFn(writerRhsName, writerMethod, writerLine, depth + 1)
      }
      if (resolvedPerWriter.size == writers.size && resolvedPerWriter.nonEmpty) Some(resolvedPerWriter.min) else None
    }
  }
}

val declaredArraySizeCrossFnMemo: scala.collection.mutable.Map[(String, Long, Int), Int] = scala.collection.mutable.Map.empty
val declaredArraySizeCrossFnMemoNoneAt = scala.collection.mutable.Map.empty[(String, Long, Int), Int]

def declaredArraySizeCrossFn(identName: String, m: Method, sinkLine: Int, depth: Int = 0): Option[Int] = {
  val memoKey = (identName, m.id(), sinkLine)
  declaredArraySizeCrossFnMemo.get(memoKey) match {
    case cached @ Some(_) => cached
    case None if declaredArraySizeCrossFnMemoNoneAt.get(memoKey).exists(_ <= depth) => None
    case None => declaredArraySizeCrossFnUncached(identName, m, sinkLine, depth) match {
      case result @ Some(v) => declaredArraySizeCrossFnMemo(memoKey) = v; result
      case none => declaredArraySizeCrossFnMemoNoneAt(memoKey) = depth; none
    }
  }
}

def declaredArraySizeCrossFnUncached(identName: String, m: Method, sinkLine: Int, depth: Int): Option[Int] =
  declaredArraySize(identName, m, depth = depth).orElse {
    if (depth > 15) None
    else {
      val viaParam = {
        val paramIndexOpt = m.parameter.name(identName).index.headOption
        paramIndexOpt.flatMap { paramIndex =>
          val callSites = if (totalParameterCount <= adaptiveThreshold) callInCached(m) ++ virtualCallSitesInto(m) ++ virtualDispatchCallSitesInto(m) else callInCached(m)
          if (callSites.isEmpty) None
          else {
            val resolvedPerCallSite = callSites.flatMap { call =>
              call.argument.l.collectFirst { case e: Expression if e.argumentIndex == paramIndex => e }.flatMap {
                case i: Identifier =>
                  declaredArraySizeCrossFn(i.name, call.method, call.lineNumber.getOrElse(Int.MaxValue), depth + 1)
                case _ => None
              }
            }
            if (resolvedPerCallSite.size == callSites.size && resolvedPerCallSite.nonEmpty) Some(resolvedPerCallSite.min) else None
          }
        }
      }
      val viaReturnValue = {
        val assigns = CapacityResolution.allAssignmentCallsInMethod(m).filter { a =>
          a.argument.l.headOption.exists { case i: Identifier => i.name == identName; case _ => false } &&
            a.lineNumber.getOrElse(Int.MaxValue) < sinkLine
        }.sortBy(_.lineNumber.getOrElse(Int.MaxValue))
        assigns.lastOption.flatMap(_.argument.l.drop(1).headOption).flatMap {
          case callExpr: Call =>
            callExpr.callee.headOption.flatMap { calleeM =>
              val returnExprs = calleeM.methodReturn.toReturn.astChildren.l
              val resolved = returnExprs.flatMap {
                case i: Identifier => declaredArraySizeCrossFn(i.name, calleeM, Int.MaxValue, depth + 1)
                case _ => None
              }
              if (resolved.size == returnExprs.size && resolved.nonEmpty) Some(resolved.min) else None
            }
          case _ => None
        }
      }
      if (totalParameterCount <= adaptiveThreshold)
        viaParam.orElse(viaReturnValue).orElse(globalDeclaredArraySize(identName, m, sinkLine, depth))
      else
        viaParam.orElse(viaReturnValue)
    }
  }

def resolveTypeDeclForType(typeFullName: String): Option[TypeDecl] = {
  val stripped = typeFullName.replace("*", "").trim
  cpg.typeDecl.filter(_.fullName == stripped).headOption.flatMap { td =>
    td.aliasTypeFullName match {
      case Some(real) => cpg.typeDecl.filter(_.fullName == real).headOption
      case None        => Some(td)
    }
  }
}

def isTrailingFlexibleArrayMember(td: TypeDecl, fieldName: String): Boolean = {
  val members = td.member.l
  val maxOrder = if (members.isEmpty) -1 else members.map(_.order).max
  members.find(_.name == fieldName).exists(_.order == maxOrder)
}

def declaredFieldArraySize(baseTypeFullName: String, fieldName: String): Option[Int] =
  resolveTypeDeclForType(baseTypeFullName).flatMap { td =>
    td.member.name(fieldName).typeFullName.headOption.flatMap { t =>
      CapacityResolution.firstArrayDim(t).orElse("""\[(\d+)\]""".r.findFirstMatchIn(t).flatMap(_.group(1).toIntOption))
    }.filterNot(size => size <= 1 && isTrailingFlexibleArrayMember(td, fieldName))
  }

def isAddressOfOperand126(c: Call): Boolean = c.astParent match {
  case p: Call => p.name == "<operator>.addressOf"
  case _ => false
}
def readIndexAccess = cpg.call.filter(_.name == "<operator>.indirectIndexAccess").filterNot(isAssignTarget).filterNot(isAddressOfOperand126)
def sink = readIndexAccess.argument(2)

def resolveArraySize(sinkExpr: Expression): Option[Int] = sinkExpr.astParent match {
  case iac: Call if iac.name == "<operator>.indirectIndexAccess" =>
    iac.argument.l.headOption match {
      case Some(i: Identifier) => declaredArraySize(i.name, iac.method)
      case Some(fa: Call) if fa.name == "<operator>.indirectFieldAccess" || fa.name == "<operator>.fieldAccess" =>
        for {
          base      <- fa.argument.l.headOption.collect { case i: Identifier => i }
          fieldName <- fa.argument.l.drop(1).headOption.map(_.code)
          size      <- declaredFieldArraySize(base.typeFullName, fieldName)
        } yield size
      case _ => None
    }
  case _ => None
}

def isProvablyNonNegative(e: Expression): Boolean = e match {
  case c: Call if c.name == "<operator>.and" && c.argument.l.size == 2 =>
    literalIntValue(c.argument(1)).exists(_ >= 0) || literalIntValue(c.argument(2)).exists(_ >= 0)
  case i: Identifier =>
    val t = i.typeFullName
    t.contains("unsigned") || t == "size_t" || t.startsWith("uint") || t == "uintptr_t"
  case _ => false
}

def maskLiteralValue(e: Expression): Option[Long] = CapacityResolution.unwrapCast(e) match {
  case lit: Literal =>
    val t = lit.code.trim.toLowerCase.replaceAll("[ul]+$", "")
    scala.util.Try(if (t.startsWith("0x")) java.lang.Long.parseLong(t.drop(2), 16) else t.toLong).toOption
  case other => literalIntValue(other).map(_.toLong)
}
def isModuloExprBoundedTo(e: Expression, n: Int): Boolean = CapacityResolution.unwrapCast(e) match {
  case c: Call if c.name == "<operator>.modulo" =>
    literalIntValue(c.argument(2)).exists(k => k > 0 && k <= n)
  case c: Call if c.name == "<operator>.and" && c.argument.l.size == 2 =>
    c.argument.l.exists(a => maskLiteralValue(a).exists(k => k >= 0 && k < n))
  case _ => false
}
def isShiftBoundedIndex(e: Expression, arraySize: Int): Boolean = CapacityResolution.unwrapCast(e) match {
  case c: Call if c.name == "<operator>.arithmeticShiftRight" =>
    c.argument.l.drop(1).headOption.exists {
      case sub: Call if sub.name == "<operator>.subtraction" && sub.argument.l.size == 2 =>
        literalIntValue(sub.argument(1)).contains(32) &&
          literalIntValue(sub.argument(2)).exists(n => n >= 0 && n <= 31 && (1L << n) <= arraySize)
      case _ => false
    }
  case _ => false
}
def isShiftBoundedIndexDeep(e: Expression, arraySize: Int): Boolean =
  isShiftBoundedIndex(e, arraySize) || (e match {
    case call: Call if !call.name.startsWith("<operator>") =>
      val callees = resolvedCallees(call).filterNot(_.isExternal)
      callees.nonEmpty && callees.forall { callee =>
        callee.methodReturn.toReturn.l.exists { r =>
          r.astChildren.l.collectFirst { case ex: Expression => ex }.exists(isShiftBoundedIndex(_, arraySize))
        }
      }
    case _ => false
  })
def isModuloBoundedIndex(e: Expression, arraySize: Int, depth: Int = 0): Boolean =
  isModuloExprBoundedTo(e, arraySize) || (CapacityResolution.unwrapCast(e) match {
    case tern: Call if tern.name == "<operator>.conditional" && tern.argument.l.size == 3 =>
      val trueBranch = tern.argument(2)
      val falseBranch = tern.argument(3)
      val falseIsMax = literalIntValue(falseBranch).contains(arraySize - 1) || (falseBranch match {
        case sub: Call if sub.name == "<operator>.subtraction" && sub.argument.l.size == 2 =>
          literalIntValue(sub.argument(1)).contains(arraySize) && literalIntValue(sub.argument(2)).contains(1)
        case _ => false
      })
      val trueIsModMinusOne = trueBranch match {
        case sub: Call if sub.name == "<operator>.subtraction" && sub.argument.l.size == 2 =>
          isModuloBoundedIndex(sub.argument(1), arraySize, depth + 1) && literalIntValue(sub.argument(2)).contains(1)
        case _ => false
      }
      falseIsMax && trueIsModMinusOne
    case _ => false
  }) || (if (depth > 3) false else e match {
    case ident: Identifier =>
      val m = ident.method
      val useLine = ident.lineNumber.getOrElse(Int.MaxValue)
      val assignsToIdent = CapacityResolution.allAssignmentCallsInMethod(m).filter { a =>
        a.argument.l.headOption.exists { case i: Identifier => i.name == ident.name; case _ => false } &&
          a.lineNumber.getOrElse(Int.MaxValue) < useLine
      }
      assignsToIdent.nonEmpty && assignsToIdent.forall { a =>
        a.argument.l.drop(1).headOption.exists(rhs => isModuloBoundedIndex(rhs, arraySize, depth + 1))
      }
    case _ => false
  })

val byteIndexTypes = Set("uint8_t", "unsignedchar", "signedchar", "char", "int8_t", "u_char", "u_int8_t", "__uint8_t", "byte")
def declaredElementTypeIsByte(baseName: String, m: Method): Boolean =
  (m.local.name(baseName).typeFullName.l ++ m.parameter.name(baseName).typeFullName.l).headOption.exists { t =>
    val base = t.replace("*", "").replaceAll("""\[.*?\]""", "").replaceAll("\\s+", "").toLowerCase
    byteIndexTypes.contains(base)
  }
def isByteTypedIndexExpr(e: Expression, m: Method): Boolean = e match {
  case iac: Call if iac.name == "<operator>.indirectIndexAccess" =>
    iac.argument.l.headOption.collect { case i: Identifier => i.name }.exists(declaredElementTypeIsByte(_, m))
  case i: Identifier => declaredElementTypeIsByte(i.name, m)
  case _ => false
}
val byteTypeNames126 = byteIndexTypes ++ Set("u8", "uint8", "guint8", "guchar", "uchar", "cmsuint8number", "png_byte", "u_int8", "byte_t", "uint_least8_t")
def isByteTypeName126(t: String): Boolean = {
  val b = t.replace("*", "").replaceAll("""\[.*?\]""", "").replaceAll("\\b(const|volatile)\\b", "").replaceAll("\\s+", "").toLowerCase
  byteTypeNames126.contains(b) || byteTypeNames126.contains(b.split("[.:]").last)
}
def byteBound(e: Expression, m: Method, depth: Int = 0): Option[Int] = if (depth > 4) None else e match {
  case i: Identifier =>
    if (isByteTypeName126(i.typeFullName) && !i.typeFullName.contains("*") && !i.typeFullName.contains("[")) Some(256)
    else if (declaredElementTypeIsByte(i.name, m) && !(m.local.name(i.name).typeFullName.l ++ m.parameter.name(i.name).typeFullName.l).exists(t => t.contains("*") || t.contains("["))) Some(256)
    else None
  case c: Call if c.name == "<operator>.indirectIndexAccess" =>
    if (isByteTypedIndexExpr(c, m)) Some(256)
    else c.argument.l.headOption.collect { case i: Identifier => i.typeFullName }.filter(isByteTypeName126).map(_ => 256)
  case c: Call if c.name == "<operator>.fieldAccess" || c.name == "<operator>.indirectFieldAccess" =>
    c.argument.l.drop(1).headOption.collect { case f: FieldIdentifier => f.canonicalName }.flatMap { fn =>
      val ts = cpg.member.name(fn).typeFullName.l
      if (ts.nonEmpty && ts.forall(t => isByteTypeName126(t) && !t.contains("*") && !t.contains("["))) Some(256) else None
    }
  case c: Call if c.name == "<operator>.cast" =>
    if (isByteCastExpr(c)) Some(256) else c.argument.l.lastOption.flatMap(byteBound(_, m, depth + 1))
  case c: Call if c.name == "<operator>.xor" || c.name == "<operator>.or" =>
    val bs = c.argument.l.map(byteBound(_, m, depth + 1))
    if (bs.size == 2 && bs.forall(_.contains(256))) Some(256) else None
  case c: Call if c.name == "<operator>.arithmeticShiftRight" || c.name == "<operator>.logicalShiftRight" || c.name == "<operator>.shiftRight" =>
    c.argument.l match {
      case List(x, k) => for { b <- byteBound(x, m, depth + 1); kv <- CapacityResolution.literalIntValue(k) if kv >= 0 && kv < 8 } yield math.max(1, b >> kv.toInt)
      case _ => None
    }
  case c: Call if !c.name.startsWith("<operator>") =>
    val rts = c.callee.l.map(_.methodReturn.typeFullName)
    if (rts.nonEmpty && rts.forall(t => isByteTypeName126(t) && !t.contains("*"))) Some(256) else None
  case _ => None
}
def isByteIndexSafeFor256(e: Expression, arraySize: Int, m: Method): Boolean =
  (arraySize == 256 && isByteTypedIndexExpr(e, m)) || byteBound(e, m).exists(_ <= arraySize)

def isByteCastExpr(e: Expression): Boolean = e match {
  case c: Call if c.name == "<operator>.cast" =>
    val base = c.typeFullName.replace("*", "").replaceAll("""\[.*?\]""", "").replaceAll("\\s+", "").toLowerCase
    byteIndexTypes.contains(base)
  case _ => false
}
def isByteBoundedExpr(e: Expression, m: Method): Boolean = isByteTypedIndexExpr(e, m) || isByteCastExpr(e)
def isByteIndexedOffsetSafe(e: Expression, arraySize: Int, m: Method): Boolean = e match {
  case add: Call if add.name == "<operator>.addition" =>
    val args = add.argument.l
    args.size == 2 && ((literalIntValue(args(0)), literalIntValue(args(1))) match {
      case (Some(c), None) => isByteBoundedExpr(args(1), m) && c >= 0 && c + 256 <= arraySize
      case (None, Some(c)) => isByteBoundedExpr(args(0), m) && c >= 0 && c + 256 <= arraySize
      case _ => false
    })
  case _ => false
}
def isByteIndexSafe(e: Expression, arraySize: Int, m: Method): Boolean =
  isByteIndexSafeFor256(e, arraySize, m) || isByteIndexedOffsetSafe(e, arraySize, m)

def valueSummary(sizeOpt: Option[Int], idxOpt: Option[Int]): String = {
  val s1 = sizeOpt.map(v => s"$v elements (resolved)").getOrElse("unresolved")
  val s2 = idxOpt.map(v => s"$v (resolved)").getOrElse("unresolved")
  s"array size: $s1; index: $s2"
}

import ValueRangeQueryApi._
new ValueRangeCpgPass(cpg).createAndApply()

import InterproceduralVRAQueryApi._
InterproceduralVRA.run(cpg)

def vraClassify(sinkExpr: Expression): Option[(Boolean, String)] =
  resolveArraySize(sinkExpr).flatMap { size =>
    sinkExpr.valueRange match {
      case Bottom => Some((true, "sink unreachable: VRA proves the guarding condition cannot hold"))
      case Range(Finite(lo), Finite(hi)) =>
        Some((lo >= 0 && hi < size, s"VRA-resolved index range [$lo, $hi] against array size $size"))
      case _ =>
        sinkExpr.valueRangeCrossFn match {
          case Range(Finite(lo), Finite(hi)) if lo < 0 || hi >= size =>
            Some((false, s"VRA cross-function-resolved index range [$lo, $hi] against array size $size"))
          case Range(Finite(_), Finite(_)) =>
            sinkExpr.valueRangeCrossFnClosed match {
              case Some(Range(Finite(lo), Finite(hi))) if lo >= 0 && hi < size =>
                Some((true, s"VRA cross-function-resolved (closed caller set) index range [$lo, $hi] against array size $size"))
              case _ => None
            }
          case _ => None
        }
    }
  }

val allSinks = sink.l
val (literalIndexed, rest) = allSinks.partition(s => literalIntValue(s).isDefined)
lazy val vraDecided: List[(Expression, Boolean, String)] =
  if (totalParameterCount <= adaptiveThreshold)
    rest.flatMap(s => vraClassify(s).map { case (safe, summary) => (s, safe, summary) })
  else Nil
val vraDecidedIds = vraDecided.map(_._1.id()).toSet
val nonLiteralIndexed = rest.filterNot(s => vraDecidedIds.contains(s.id()))

val stlSequenceContainerTypeMarkers = Set("std.vector", "std.deque", "std.list", "std.basic_string", "std.string")
def isStlSequenceContainerType(typeFullName: String): Boolean = {
  val t = typeFullName.replace("&", "").trim
  stlSequenceContainerTypeMarkers.contains(t)
}

def receiverDeclaredType(e: Expression): Option[String] = e match {
  case i: Identifier =>
    (i.method.local.name(i.name).typeFullName.l.headOption orElse i.method.parameter.name(i.name).typeFullName.l.headOption)
  case fa: Call if fa.name == "<operator>.fieldAccess" || fa.name == "<operator>.indirectFieldAccess" =>
    fa.argument.l match {
      case List(base: Expression, field) =>
        receiverDeclaredType(base).flatMap { baseType =>
          val cleanBase = baseType.replace("*", "").replace("&", "").trim
          CapacityResolution.resolveStructTypeDecl(cleanBase).flatMap(_.member.name(field.code).typeFullName.l.headOption)
        }
      case _ => None
    }
  case _ => None
}

lazy val stlFrontBackSinks: List[Call] =
  cpg.call.name("front", "back").l.filter { c =>
    c.argument.l.headOption.flatMap(receiverDeclaredType).exists(isStlSequenceContainerType)
  }

def provesNonEmpty(cond: Expression, receiverCode: String): Boolean = {
  def isSizeCallOnReceiver(e: Expression): Boolean = e match {
    case sc: Call if sc.name == "size" => sc.argument.l.headOption.exists(_.code.trim == receiverCode)
    case _ => false
  }
  def isZero(e: Expression): Boolean = e match { case l: Literal => l.code.trim == "0"; case _ => false }
  def isOne(e: Expression): Boolean = e match { case l: Literal => l.code.trim == "1"; case _ => false }
  cond match {
    case c: Call if c.name == "<operator>.logicalNot" && c.argument.l.size == 1 =>
      c.argument(1) match {
        case inner: Call if inner.name == "empty" => inner.argument.l.headOption.exists(_.code.trim == receiverCode)
        case _ => false
      }
    case c: Call if c.argument.l.size == 2 =>
      val (a, b) = (c.argument(1), c.argument(2))
      (c.name, isSizeCallOnReceiver(a), isSizeCallOnReceiver(b)) match {
        case ("<operator>.greaterThan", true, false) => isZero(b)
        case ("<operator>.lessThan", false, true) => isZero(a)
        case ("<operator>.greaterEqualsThan", true, false) => isOne(b)
        case ("<operator>.lessEqualsThan", false, true) => isOne(a)
        case ("<operator>.notEquals", true, false) => isZero(b)
        case ("<operator>.notEquals", false, true) => isZero(a)
        case _ => false
      }
    case _ => false
  }
}

def provesEmpty(cond: Expression, receiverCode: String): Boolean = {
  def isSizeCallOnReceiver(e: Expression): Boolean = e match {
    case sc: Call if sc.name == "size" => sc.argument.l.headOption.exists(_.code.trim == receiverCode)
    case _ => false
  }
  def isZero(e: Expression): Boolean = e match { case l: Literal => l.code.trim == "0"; case _ => false }
  def isPositiveInt(e: Expression): Boolean = e match {
    case l: Literal => l.code.trim.toIntOption.exists(_ >= 1)
    case _ => false
  }
  cond match {
    case c: Call if c.name == "empty" => c.argument.l.headOption.exists(_.code.trim == receiverCode)
    case c: Call if c.argument.l.size == 2 =>
      val (a, b) = (c.argument(1), c.argument(2))
      (c.name, isSizeCallOnReceiver(a), isSizeCallOnReceiver(b)) match {
        case ("<operator>.lessThan", true, false) => isPositiveInt(b)
        case ("<operator>.greaterThan", false, true) => isPositiveInt(a)
        case ("<operator>.lessEqualsThan", true, false) => isZero(b)
        case ("<operator>.greaterEqualsThan", false, true) => isZero(a)
        case ("<operator>.equals", true, false) => isZero(b)
        case ("<operator>.equals", false, true) => isZero(a)
        case _ => false
      }
    case _ => false
  }
}

def hasEarlierGuardWithReturn(m: Method, receiverCode: String, beforeLine: Int): Boolean =
  m.ast.isControlStructure.filter(_.controlStructureType == "IF").l.exists { ifStmt =>
    ifStmt.lineNumber.getOrElse(Int.MaxValue) < beforeLine &&
      ifStmt.condition.l.headOption.exists {
        case emptyCall: Call if emptyCall.name == "empty" =>
          emptyCall.argument.l.headOption.exists(_.code.trim == receiverCode) && ifStmt.whenTrue.ast.isReturn.nonEmpty
        case _ => false
      }
  }

def isInsideNonEmptyGuardedRegion(m: Method, sink: Call, receiverCode: String): Boolean = {
  def contains(root: AstNode, target: AstNode): Boolean = root.id() == target.id() || root.ast.exists(_.id() == target.id())
  val ifGuarded = m.ast.isControlStructure.filter(_.controlStructureType == "IF").l.exists { ifStmt =>
    ifStmt.condition.l.headOption.exists(c => provesNonEmpty(c, receiverCode)) &&
      ifStmt.whenTrue.l.exists(root => contains(root, sink))
  }
  lazy val andGuarded = m.ast.isCall.filter(_.name == "<operator>.logicalAnd").l.exists { and =>
    and.argument.l match {
      case List(lhs, rhs) => provesNonEmpty(lhs, receiverCode) && contains(rhs, sink)
      case _ => false
    }
  }
  lazy val orGuarded = m.ast.isCall.filter(_.name == "<operator>.logicalOr").l.exists { or =>
    or.argument.l match {
      case List(lhs, rhs) => provesEmpty(lhs, receiverCode) && contains(rhs, sink)
      case _ => false
    }
  }
  ifGuarded || andGuarded || orGuarded
}

val mutatingPushCallNames = Set("push_back", "emplace_back", "push_front", "emplace_front")
def hasEarlierPush(m: Method, receiverCode: String, beforeLine: Int): Boolean =
  m.ast.isCall.filter(c => mutatingPushCallNames.contains(c.name)).l.exists { c =>
    c.lineNumber.getOrElse(Int.MaxValue) < beforeLine &&
      c.argument.l.headOption.exists(_.code.trim == receiverCode)
  }

def emitStlFrontBackOverread(sink: Call): Unit = {
  val receiverOpt = sink.argument.l.headOption
  val receiverCode = receiverOpt.map(_.code.trim).getOrElse("?")
  val sinkLine = sink.lineNumber.getOrElse(Int.MaxValue)
  val guarded = hasEarlierGuardWithReturn(sink.method, receiverCode, sinkLine) ||
    isInsideNonEmptyGuardedRegion(sink.method, sink, receiverCode) ||
    hasEarlierPush(sink.method, receiverCode, sinkLine)
  if (!guarded) {
    receiverOpt.foreach { receiver =>
      val question = s"'${sink.code}' calls .${sink.name}() on '$receiverCode' at line $sinkLine with no earlier .empty()/.size() " +
        s"check or push/emplace call proving it's non-empty found anywhere in this function. Given everything visible in this " +
        s"function (including any guard shape this checker's fixed set of recognized idioms might not cover), is " +
        s"'$receiverCode' genuinely guaranteed non-empty at this point? If you cannot be sure, answer UNSAFE."
      emitOracleGated("medium",
        s"'${sink.code}' calls .${sink.name}() on '$receiverCode' with no earlier .empty()/.size() check proving it's non-empty",
        List(receiver, sink), recordOverreadAmbiguous(sinkLine, receiverCode, sink.method, question))
    }
  }
}

val emitter = new Emitter("__VISHAP_OUT_FILE__")
def emit(confidence: String, summary: String, elems: List[Expression]): Unit = {
  val conf = if (confidence == "high") High else Medium
  emitter.emit(conf, elems.map(FlowStep.of), Some(summary))
}
def emitOracleGated(confidence: String, summary: String, elems: List[Expression], oracleKey: (String, Int)): Unit = {
  val conf = if (confidence == "high") High else Medium
  emitter.emitOracleGated(conf, elems.map(FlowStep.of), Some(summary), Map.empty, oracleKey)
}

def recordOverreadAmbiguous(sinkLine: Int, identName: String, m: Method, question: String): (String, Int) = {
  LLMOracle.recordAmbiguous(sinkLine, identName, m, "overread_safety", question)
  (identName, sinkLine)
}

def validatedViaCallee(sinkExpr: Expression): Boolean = sinkExpr match {
  case idx: Identifier =>
    val sinkLine = idx.lineNumber.getOrElse(Int.MaxValue)
    idx.method.ast.isCall.filter(_.name == "<operator>.assignment").l
      .filter(_.argument.l.headOption.exists { case i: Identifier => i.name == idx.name; case _ => false })
      .filter(_.lineNumber.getOrElse(Int.MaxValue) < sinkLine)
      .sortBy(_.lineNumber.getOrElse(Int.MaxValue)).lastOption
      .flatMap(_.argument.l.drop(1).headOption)
      .collect { case callExpr: Call => callExpr }
      .exists { callExpr =>
        val callees = resolvedCallees(callExpr).filterNot(_.isExternal)
        callees.nonEmpty && callees.forall { callee =>
          val calleeSummary = FunctionSummaryQueryApi.summaryFor(callee)
          callExpr.argument.l.exists { arg =>
            val pos = arg.argumentIndex
            calleeSummary.complete && calleeSummary.validatesParams.contains(pos) &&
              calleeSummary.taintPassThroughParams.contains(pos)
          }
        }
      }
  case _ => false
}

def copySourceSink =
  cpg.call.name("strcpy", "wcscpy", "strcat", "wcscat").argument(2) ++
    cpg.call.name("memcpy", "memmove", "strncpy", "strncat", "wcsncpy", "wcsncat").argument(2)

def emitCopySourceOverread(sinkExpr: Expression): Unit = {
  sinkExpr match {
    case i: Identifier =>
      val srcCap = declaredArraySizeCrossFn(i.name, sinkExpr.method, sinkExpr.lineNumber.getOrElse(Int.MaxValue))
      srcCap.foreach { cap =>
        val lenArgOpt = sinkExpr.astParent match {
          case c: Call if List("memcpy", "memmove", "strncpy", "strncat", "wcsncpy", "wcsncat").contains(c.name) => c.argument.l.lift(2)
          case _ => None
        }
        val lenOpt = lenArgOpt.flatMap(literalIntValue)
        val summ = valueSummary(srcCap, lenOpt)
        lenOpt match {
          case Some(len) if len > cap => emit("high", summ, List(sinkExpr))
          case Some(_) => ()
          case None =>
            val sinkLine = sinkExpr.lineNumber.getOrElse(Int.MaxValue)
            val question = s"The source buffer `${i.name}` here has a resolved capacity of $cap bytes, " +
              s"but the copy length argument at `${sinkExpr.astParent.code}` does not resolve to a literal - " +
              s"is the length actually copied here provably <= $cap bytes, given everything in this function?"
            emitOracleGated("medium", summ, List(sinkExpr), recordOverreadAmbiguous(sinkLine, i.name, sinkExpr.method, question))
        }
      }
    case _ => ()
  }
}

var taintedSinkIds: Set[Long] = Set.empty

def classifyAndEmit(f: io.joern.dataflowengineoss.language.Path): Unit = {
  f.elements.lastOption match {
    case Some(sinkExpr: Expression) =>
      taintedSinkIds = taintedSinkIds + sinkExpr.id()
      val elems = f.elements.l.collect { case e: Expression => e }
      val arraySizeOpt = resolveArraySize(sinkExpr)
      if (arraySizeOpt.isDefined && !isProvablyNonNegative(sinkExpr) && !validatedViaCallee(sinkExpr) &&
          !arraySizeOpt.exists(size => isModuloBoundedIndex(sinkExpr, size)) &&
          !arraySizeOpt.exists(size => isByteIndexSafe(sinkExpr, size, sinkExpr.method)) &&
          !arraySizeOpt.exists(size => isShiftBoundedIndexDeep(sinkExpr, size)) &&
          !arraySizeOpt.exists(size => loopBoundSafeAtSink(sinkExpr, size)) &&
          !isInsideAssertLikeCall(sinkExpr)) {
        (arraySizeOpt, sinkExpr) match {
          case (Some(size), idx: Identifier) =>
            val sinkLine = idx.lineNumber.getOrElse(Int.MaxValue)
            val question = s"The array being indexed here has a resolved capacity of $size bytes, " +
              s"but the index expression `${idx.code}` at line $sinkLine does not resolve to a literal and " +
              s"isn't provably non-negative by this checker's own structural check - is this specific read " +
              s"provably within bounds (index >= 0 and < $size), given everything in this function?"
            emitOracleGated("medium", valueSummary(arraySizeOpt, None), elems, recordOverreadAmbiguous(sinkLine, idx.name, idx.method, question))
          case _ => emit("medium", valueSummary(arraySizeOpt, None), elems)
        }
      }
    case _ => ()
  }
}

def loopBoundValue(x: Expression, m: Method, beforeLine: Int): Option[Int] = literalIntValue(x).orElse {
  x match {
    case c: Call if c.name == "<operator>.cast" => c.argument.l.lastOption.flatMap(a => loopBoundValue(a, m, beforeLine))
    case id: Identifier =>
      val assigns = m.ast.isCall.name("<operator>.assignment").l
        .filter(a => a.argument.l.headOption.exists { case i: Identifier => i.name == id.name; case _ => false } &&
          a.lineNumber.getOrElse(Int.MaxValue) < beforeLine)
        .sortBy(_.lineNumber.getOrElse(Int.MaxValue))
      assigns.lastOption.flatMap { a =>
        a.argument.l.drop(1).headOption.flatMap {
          case c: Call if (c.name == "strlen" || c.name == "wcslen") && c.argument.l.size == 1 =>
            c.argument.l.headOption.collect { case b: Identifier => b.name }
              .flatMap(b => CapacityResolution.resolveStrlenOfBuffer(b, m, a.lineNumber.getOrElse(beforeLine)))
          case other => literalIntValue(other)
        }
      }
    case _ => None
  }
}

def baseElemIsOneByte(name: String, m: Method): Boolean =
  (m.local.name(name).typeFullName.l ++ m.parameter.name(name).typeFullName.l).headOption.exists { t =>
    val elem = t.replaceAll("\\[.*?\\]", "").replace("*", "").replaceAll("\\s+", "").toLowerCase
    Set("char", "unsignedchar", "signedchar", "uint8_t", "int8_t").contains(elem)
  }

def declaredElementCount(name: String, m: Method): Option[Int] =
  (m.local.nameExact(name).typeFullName.l ++ m.parameter.nameExact(name).typeFullName.l).headOption
    .flatMap(t => "\\[(\\d+)\\]".r.findFirstMatchIn(t).flatMap(mt => scala.util.Try(mt.group(1).toInt).toOption))

def baseIdentElementCount(sinkExpr: Expression): Option[Int] = sinkExpr.astParent match {
  case iac: Call if iac.name == "<operator>.indirectIndexAccess" =>
    iac.argument.l.headOption.collect { case b: Identifier => b.typeFullName }
      .flatMap(t => "\\[(\\d+)\\]".r.findFirstMatchIn(t).flatMap(mt => scala.util.Try(mt.group(1).toInt).toOption))
  case _ => None
}
def singleCopySource(idx: Identifier): Option[Identifier] = {
  val asg = idx.method.ast.isCall.name("<operator>.assignment").l
    .filter(a => a.argument.l.headOption.exists { case i: Identifier => i.name == idx.name; case _ => false })
  if (asg.size != 1) None
  else asg.head.argument.l.drop(1).headOption.collect { case j: Identifier if j.name != idx.name => j }
}

def unwrapCastLit(e: Expression): Option[Int] = e match {
  case c: Call if c.name == "<operator>.cast" => c.argument.l.lastOption.flatMap(unwrapCastLit)
  case other => literalIntValue(other)
}
def loopBoundProvesSafe(sinkExpr: Expression, size: Int): Boolean = sinkExpr match {
  case idx0: Identifier if loopBoundProvesSafeFor(idx0, idx0.name, size) => true
  case idx0: Identifier => singleCopySource(idx0).exists(src => loopBoundProvesSafeFor(idx0, src.name, size))
  case _ => false
}

def loopBoundProvesSafeFor(startNode: Identifier, idxName: String, size: Int): Boolean = {
    val idx = startNode
    val m = idx.method
    val sinkLine = idx.lineNumber.getOrElse(Int.MaxValue)
    val startsNonNegative =
      m.local.nameExact(idxName).typeFullName.l.headOption.exists(t => t.contains("unsigned") || t == "size_t") ||
        m.ast.isCall.name("<operator>.assignment").l.exists(a =>
          a.argument.l.headOption.exists { case i: Identifier => i.name == idxName; case _ => false } &&
            a.lineNumber.getOrElse(Int.MaxValue) < sinkLine &&
            a.argument.l.drop(1).headOption.flatMap(unwrapCastLit).exists(_ >= 0))
    var current: AstNode = idx
    var steps = 0
    var proved = false
    while (!proved && steps < 25) {
      steps += 1
      current.astParent match {
        case cs: ControlStructure =>
          cs.condition.l.headOption match {
            case Some(cond: Call) if (cond.name == "<operator>.lessThan" || cond.name == "<operator>.lessEqualsThan") &&
                cond.argument.l.headOption.exists { case i: Identifier => i.name == idxName; case _ => false } =>
              val exclusiveBound = cond.argument.l.drop(1).headOption
                .flatMap(x => loopBoundValue(x, m, cs.lineNumber.getOrElse(sinkLine)))
                .map(b => if (cond.name == "<operator>.lessEqualsThan") b + 1 else b)
              if (startsNonNegative && exclusiveBound.exists(_ <= size)) proved = true
            case _ => ()
          }
          current = cs
        case _: Method => steps = 99
        case parent: AstNode => current = parent
      }
    }
    proved
}

def loopBoundSafeAtSink(sinkExpr: Expression, size: Int): Boolean =
  scala.util.Try(loopBoundSafeAtSinkUnsafe(sinkExpr, size)).getOrElse(false)
def loopBoundSafeAtSinkUnsafe(sinkExpr: Expression, size: Int): Boolean = {
  val arrOpt = sinkExpr.astParent match {
    case iac: Call if iac.name == "<operator>.indirectIndexAccess" && iac.argument.l.lift(1).exists(_.id() == sinkExpr.id()) =>
      iac.argument.l.headOption.collect { case i: Identifier => i.name }
    case _ => None
  }
  arrOpt.exists(n => baseElemIsOneByte(n, sinkExpr.method) ||
    declaredElementCount(n, sinkExpr.method).orElse(baseIdentElementCount(sinkExpr)).contains(size)) &&
    loopBoundProvesSafe(sinkExpr, size)
}

def emitUntaintedReadOverread(sinkExpr: Expression): Unit = {
  if (!taintedSinkIds.contains(sinkExpr.id())) {
    val arrOpt = sinkExpr.astParent match {
      case iac: Call if iac.name == "<operator>.indirectIndexAccess" =>
        iac.argument.l.headOption.collect { case i: Identifier => i.name }
      case _ => None
    }
    val sinkLine = sinkExpr.lineNumber.getOrElse(Int.MaxValue)
    val arraySizeOpt = arrOpt.flatMap(n => declaredArraySizeCrossFn(n, sinkExpr.method, sinkLine))
    arraySizeOpt.filterNot(size =>
      loopBoundSafeAtSink(sinkExpr, size) ||
      isModuloBoundedIndex(sinkExpr, size) || isByteIndexSafe(sinkExpr, size, sinkExpr.method) ||
      isShiftBoundedIndexDeep(sinkExpr, size) ||
      isInsideAssertLikeCall(sinkExpr)
    ).foreach { size =>
      sinkExpr match {
        case idx: Identifier =>
          val question = s"The array being indexed here has a resolved capacity of $size bytes, " +
            s"but the loop/index bound on `${idx.code}` at line $sinkLine doesn't resolve to a literal, " +
            s"a literal-assigned variable, or a strlen()-of-a-known-filled-buffer pattern this checker " +
            s"recognizes - is this specific read provably within bounds (index < $size) here, given " +
            s"everything in this function?"
          emitOracleGated("medium", valueSummary(Some(size), None), List(sinkExpr), recordOverreadAmbiguous(sinkLine, idx.name, idx.method, question))
        case _ => emit("medium", valueSummary(Some(size), None), List(sinkExpr))
      }
    }
  }
}

try {
  import PointsToQueryApi._
  new PointsToCpgPass(cpg).createAndApply()
  FunctionSummaryCpgPass.run(cpg)
  val discovery = TaintPipeline(adaptiveSource, nonLiteralIndexed).relay(CrossFunctionAddressOf).discover()
  discovery.allFlows.foreach(classifyAndEmit)

  if (totalParameterCount <= adaptiveThreshold) {
    literalIndexed.foreach {
      case sinkExpr: Expression =>
        val size = resolveArraySize(sinkExpr)
        val idx = literalIntValue(sinkExpr)
        (size, idx) match {
          case (Some(sz), Some(i)) if i >= sz => emit("high", valueSummary(size, idx), List(sinkExpr))
          case _ => ()
        }
      case _ => ()
    }
  }

  vraDecided.foreach { case (sinkExpr, safe, summary) =>
    if (!safe) emit("high", summary, List(sinkExpr))
  }

  cpg.call.name("<operator>.logicalAnd").l.foreach { and =>
    val args = and.argument.l
    if (args.size == 2) {
      args(1) match {
        case cmp: Call if cmp.name == "<operator>.lessThan" || cmp.name == "<operator>.lessEqualsThan" =>
          val boundedIdx = cmp.argument.l.headOption.collect { case i: Identifier => i.name }
          boundedIdx.foreach { idxName =>
            args(0).ast.isCall.name("<operator>.indirectIndexAccess").l
              .filter(_.argument.l.drop(1).headOption.exists { case i: Identifier => i.name == idxName; case _ => false })
              .filter(_.argument.l.headOption.exists { case _: Identifier => true; case _ => false })
              .foreach { read =>
                val readLine = read.lineNumber.getOrElse(Int.MaxValue)
                val question = s"'${read.code}' at line $readLine is read before the bound check '${cmp.code}' appears (on the right " +
                  s"of a short-circuit &&) - when $idxName reaches the bound, this read has already run one element past it, UNLESS " +
                  s"the left-hand condition of the && already independently guarantees $idxName is in range by some other means. " +
                  s"Given everything visible in this function, is the read at '${read.code}' genuinely safe despite the bound check " +
                  s"coming second? If you cannot be sure, answer UNSAFE."
                emitOracleGated("medium",
                  s"'${read.code}' is read before the bound check '${cmp.code}' on the right of && - when $idxName reaches the bound the read is already one element past it",
                  List(read), recordOverreadAmbiguous(readLine, idxName, read.method, question))
              }
          }
        case _ => ()
      }
    }
  }

  if (totalParameterCount <= adaptiveThreshold) {
    copySourceSink.l.foreach(emitCopySourceOverread)
    nonLiteralIndexed.foreach(emitUntaintedReadOverread)
  }

  stlFrontBackSinks.foreach(emitStlFrontBackOverread)

val readFieldAccessOps = Set("<operator>.fieldAccess", "<operator>.indirectFieldAccess")
val readCapacitySuffixesNorm = List("max", "cap", "capacity", "size")

def normalizeFieldName(s: String): String = s.toLowerCase.replace("_", "")

def capacityCandidatesNorm(field: String): Set[String] = {
  val nf = normalizeFieldName(field)
  readCapacitySuffixesNorm.flatMap(suf => List(nf + suf, suf + nf)).toSet
}

def readFieldValueTypeName(e: Option[Expression]): Option[String] = e match {
  case Some(i: Identifier) => Some(i.typeFullName)
  case Some(c: Call) if readFieldAccessOps.contains(c.name) && c.typeFullName != "ANY" => Some(c.typeFullName)
  case Some(c: Call) if readFieldAccessOps.contains(c.name) =>
    val fld = c.argument.l.drop(1).headOption.map(_.code)
    readFieldValueTypeName(c.argument.l.headOption).flatMap(t => CapacityResolution.resolveStructTypeDecl(t)).flatMap { d =>
      fld.flatMap(f => d.member.l.find(_.name == f))
    }.map(_.typeFullName)
  case _ => None
}

def emitSiblingCapacityIndexRead(iac: Call): Unit = {
  (iac.argument.l.find(_.argumentIndex == 1), iac.argument.l.find(_.argumentIndex == 2)) match {
    case (Some(fa: Call), Some(idx)) if readFieldAccessOps.contains(fa.name) =>
      val field = fa.argument.l.drop(1).headOption.map(_.code).getOrElse("")
      readFieldValueTypeName(fa.argument.l.headOption).flatMap(t => CapacityResolution.resolveStructTypeDecl(t)).foreach { decl =>
        val normMembers = decl.member.name.l.map(m => normalizeFieldName(m) -> m).toMap
        capacityCandidatesNorm(field).flatMap(normMembers.get).headOption.foreach { capName =>
          idx match {
            case i: Identifier =>
              val on = i.name
              val m = iac.method
              def mentionsBoth(cmp: Call): Boolean =
                cmp.argument.l.exists { case a: Identifier => a.name == on; case _ => false } &&
                  cmp.argument.l.exists(_.code.split("\\W+").contains(capName))
              val safeGuard = m.ast.isCall.name("<operator>.greaterEqualsThan", "<operator>.lessThan", "<operator>.equals").l.exists(mentionsBoth)
              if (!safeGuard) {
                val offByOne = m.ast.isCall.name("<operator>.greaterThan").l.exists { cmp =>
                  cmp.argument.l.headOption.exists { case a: Identifier => a.name == on; case _ => false } &&
                    cmp.argument.l.drop(1).headOption.exists(_.code.split("\\W+").contains(capName))
                }
                if (offByOne) {
                  val iacLine = iac.lineNumber.getOrElse(Int.MaxValue)
                  val summary = s"'$field' is a pointer field whose capacity is tracked by '$capName'; index '$on' is checked against it only by a strict '>' (the boundary value still passes) before indexing '$field'"
                  val question = s"index '$on' is checked against capacity field '$capName' only by a strict '>' comparison at line " +
                    s"$iacLine before indexing '$field' - when '$on' equals '$capName' exactly, this guard passes but the index is " +
                    s"still one past the last valid element. Given everything visible in this function, is there some OTHER " +
                    s"reason '$on' can never actually equal '$capName' at this point (e.g. it's always strictly less for some " +
                    s"other proven reason), making this read genuinely safe despite the off-by-one-shaped guard? If you cannot " +
                    s"be sure, answer UNSAFE."
                  emitOracleGated("medium", summary, List(iac), recordOverreadAmbiguous(iacLine, on, m, question))
                }
              }
            case _ => ()
          }
        }
      }
    case _ => ()
  }
}

readIndexAccess.l.foreach(emitSiblingCapacityIndexRead)

} finally {
  emitter.close()
  LLMOracle.writeAmbiguousSites("__VISHAP_ORACLE_SITES_FILE__")
}
