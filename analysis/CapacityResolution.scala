package io.joern.vishap.capacity

import io.shiftleft.codepropertygraph.generated.nodes.{
  AstNode, Call, ControlStructure, Expression, FieldIdentifier, Identifier, Literal, MethodRef, Method
}
import io.shiftleft.semanticcpg.language._

object CapacityResolution {

  def adaptiveThreshold: Int = 30000

  lazy val totalParameterCount: Int = cpg.method.parameter.size

  def esc(s: String): String = {
    val sb = new StringBuilder(s.length + 16)
    var i = 0
    while (i < s.length) {
      s.charAt(i) match {
        case '\\' => sb.append("\\\\")
        case '"'  => sb.append("\\\"")
        case '\n' => sb.append("\\n")
        case '\r' => ()
        case '\t' => sb.append("\\t")
        case '\b' => sb.append("\\b")
        case '\f' => sb.append("\\f")
        case c if c < ' ' => sb.append(f"\\u${c.toInt}%04x")
        case c => sb.append(c)
      }
      i += 1
    }
    sb.toString
  }

  sealed trait BranchStatus
  case object Transparent extends BranchStatus
  case object Dead extends BranchStatus
  case object RealBranch extends BranchStatus

  def literalBoolCondition(condExpr: Expression): Option[Boolean] = condExpr match {
    case lit: Literal =>
      val c = lit.code.trim
      if (c == "1" || c == "true") Some(true)
      else if (c == "0" || c == "false") Some(false)
      else None
    case c: Call if c.argument.l.size == 2 =>
      val args = c.argument.l
      val opOpt: Option[(Int, Int) => Boolean] = c.name match {
        case "<operator>.equals"            => Some(_ == _)
        case "<operator>.notEquals"         => Some(_ != _)
        case "<operator>.lessThan"          => Some(_ < _)
        case "<operator>.lessEqualsThan"    => Some(_ <= _)
        case "<operator>.greaterThan"       => Some(_ > _)
        case "<operator>.greaterEqualsThan" => Some(_ >= _)
        case _ => None
      }
      for {
        op <- opOpt
        a <- literalIntValue(args(0))
        b <- literalIntValue(args(1))
      } yield op(a, b)
    case _ => None
  }

  def branchStatus(node: AstNode): BranchStatus = node.astParent match {
    case m: Method => Transparent
    case cs: ControlStructure if cs.controlStructureType == "IF" =>
      val condLitOpt = cs.condition.headOption.flatMap {
        case e: Expression => literalBoolCondition(e)
        case _ => None
      }
      val nodeId = node.id()
      condLitOpt match {
        case Some(true) =>
          if (cs.whenTrue.ast.id.toSet.contains(nodeId)) branchStatus(cs) else Dead
        case Some(false) =>
          if (cs.whenFalse.ast.id.toSet.contains(nodeId)) branchStatus(cs) else Dead
        case None => RealBranch
      }
    case cs: ControlStructure => RealBranch
    case other => branchStatus(other)
  }

  def resolveStrlenOfBuffer(bufName: String, m: Method, beforeLine: Int): Option[Int] = {
    val fillCalls = m.ast.isCall.name("memset", "wmemset").l.filter { c =>
      c.lineNumber.getOrElse(Int.MaxValue) < beforeLine &&
        c.argument.l.headOption.exists { case i: Identifier => i.name == bufName; case _ => false }
    }.sortBy(_.lineNumber.getOrElse(Int.MaxValue))
    val viaMemset = fillCalls.lastOption.flatMap { c =>
      val args = c.argument.l
      if (args.size == 3) {
        val fillIsNonNull = args(1) match {
          case lit: Literal =>
            val t = lit.code.trim
            !Set("0", "'\\0'", "\"\\0\"", "L'\\0'", "L\"\\0\"").contains(t)
          case _ => false
        }
        if (fillIsNonNull) literalIntValue(args(2)) else None
      } else None
    }
    viaMemset.orElse {
      val assigns = allAssignmentCallsInMethod(m).filter { a =>
        a.argument.l.headOption.exists { case i: Identifier => i.name == bufName; case _ => false } &&
          a.lineNumber.getOrElse(Int.MaxValue) < beforeLine
      }.sortBy(_.lineNumber.getOrElse(Int.MaxValue))
      assigns.lastOption.flatMap(_.argument.l.drop(1).headOption).flatMap {
        case lit: Literal if lit.code.trim.stripPrefix("L").startsWith("\"") =>
          Some(lit.code.trim.stripPrefix("L").stripPrefix("\"").stripSuffix("\"").length)
        case i: Identifier => MacroStringLengths.valueOf(i.name).map(_.toInt)
        case c: Call if MacroStringLengths.valueOf(c.name).isDefined =>
          MacroStringLengths.valueOf(c.name).map(_.toInt)
        case _ => None
      }
    }
  }

  def literalIntValue(e: Expression): Option[Int] = e match {
    case lit: Literal =>
      scala.util.Try(lit.code.trim.stripSuffix("L").stripSuffix("U").stripSuffix("u").toInt).toOption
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
    case c: Call if c.name == "<operator>.multiplication" =>
      val args = c.argument.l
      if (args.size == 2) for { a <- literalIntValue(args(0)); b <- literalIntValue(args(1)) } yield a * b else None
    case c: Call if c.name == "<operator>.minus" && c.argument.l.size == 1 =>
      literalIntValue(c.argument(1)).map(v => -v)
    case c: Call if (c.name == "strlen" || c.name == "wcslen") && c.argument.l.size == 1 =>
      c.argument(1) match {
        case i: Identifier => resolveStrlenOfBuffer(i.name, i.method, c.lineNumber.getOrElse(Int.MaxValue))
        case _ => None
      }
    case c: Call if c.name == "<operator>.sizeOf" && c.argument.l.size == 1 =>
      sizeofBasicType(c.argument(1)).orElse(sizeofLocalArray(c.argument(1))).orElse(sizeofStructArg(c.argument(1)))
        .orElse(sizeofFieldAccess(c.argument(1)))
    case i: Identifier =>
      val m = i.method
      val refLine = i.lineNumber.getOrElse(Int.MinValue)
      val assigns = allAssignmentCallsInMethod(m).filter { a =>
        a.argument.l.headOption.exists { case id: Identifier => id.name == i.name; case _ => false } &&
        a.lineNumber.getOrElse(Int.MaxValue) < refLine
      }.sortBy(_.lineNumber.getOrElse(Int.MaxValue))
      val liveAssigns = assigns.filter(a => branchStatus(a) != Dead)
      val anyRealBranch = liveAssigns.exists(a => branchStatus(a) == RealBranch)
      if (anyRealBranch) None
      else liveAssigns.lastOption.flatMap { a =>
        val everMutated = mutatingCallsInMethod(m).exists { c =>
          c.argument.l.headOption.exists { case id: Identifier => id.name == i.name; case _ => false }
        } || identNameHasAddressTaken(i.name, m)
        if (everMutated) None
        else a.argument.l.drop(1).headOption.flatMap(literalIntValue)
      }
    case _ => None
  }

  val fixedWidthTypeByteSizes: Map[String, Int] = Map(
    "char" -> 1, "unsignedchar" -> 1, "signedchar" -> 1, "uint8_t" -> 1, "int8_t" -> 1,
    "u_char" -> 1, "byte" -> 1, "bool" -> 1, "_Bool" -> 1,
    "short" -> 2, "unsignedshort" -> 2, "uint16_t" -> 2, "int16_t" -> 2,
    "int" -> 4, "unsignedint" -> 4, "uint32_t" -> 4, "int32_t" -> 4, "float" -> 4,
    "uint64_t" -> 8, "int64_t" -> 8, "double" -> 8,
    "wchar_t" -> 4
  )

  def sizeofBasicType(sizeofArg: Expression): Option[Int] = sizeofArg match {
    case i: Identifier => fixedWidthTypeByteSizes.get(i.name.replaceAll("\\s+", "").toLowerCase)
    case _ => None
  }

  def sizeofLocalArray(sizeofArg: Expression): Option[Int] = sizeofArg match {
    case i: Identifier =>
      i.method.local.name(i.name).typeFullName.l.headOption.flatMap { t =>
        """^(.*?)\s*\[(\d+)\]$""".r.findFirstMatchIn(t.trim).flatMap { m =>
          val baseType = m.group(1).replaceAll("\\s+", "").toLowerCase
          val count = m.group(2).toInt
          fixedWidthTypeByteSizes.get(baseType).map(_ * count)
        }
      }
    case _ => None
  }

  def elementTypeByteSize(identName: String, m: Method): Option[Int] =
    m.local.name(identName).typeFullName.l.headOption
      .orElse(m.parameter.name(identName).typeFullName.l.headOption)
      .flatMap { t =>
        val rawElemTypeName = t.replaceAll("\\*", "").replaceAll("\\[\\d+\\]", "").trim
        val elemTypeName = rawElemTypeName.replaceAll("\\s+", "").toLowerCase
        fixedWidthTypeByteSizes.get(elemTypeName).orElse(structMemberByteSize(rawElemTypeName))
      }

  val resolveStructTypeDeclMemo: scala.collection.mutable.Map[String, Option[TypeDecl]] = scala.collection.mutable.Map.empty
  def resolveStructTypeDecl(typeName: String): Option[TypeDecl] =
    resolveStructTypeDeclMemo.getOrElseUpdate(typeName, {
      val cleanName = typeName.replace("*", "").trim
      cpg.typeDecl.filter(_.name == cleanName).l.find(_.member.nonEmpty)
        .orElse(cpg.typeDecl.filter(_.name == "_" + cleanName).l.find(_.member.nonEmpty))
    })

  val julietTestSupportTypeSizes: Map[String, Int] = Map(
    "TwoIntsClass" -> 8, "OneIntClass" -> 4, "twoIntsStruct" -> 8
  )
  def structMemberByteSize(typeName: String): Option[Int] = {
    resolveStructTypeDecl(typeName).flatMap { decl =>
      val memberSizes = decl.member.l.map { m =>
        val mt = m.typeFullName.trim
        """^(.*?)\s*\[(\d+)\]$""".r.findFirstMatchIn(mt).map { mm =>
          val baseType = mm.group(1).replaceAll("\\s+", "").toLowerCase
          val count = mm.group(2).toInt
          fixedWidthTypeByteSizes.get(baseType).map(_ * count)
        }.getOrElse {
          if (mt.endsWith("*")) Some(8)
          else fixedWidthTypeByteSizes.get(mt.replaceAll("\\s+", "").toLowerCase)
        }
      }
      if (memberSizes.forall(_.isDefined)) Some(memberSizes.flatten.sum) else None
    }.orElse(julietTestSupportTypeSizes.get(typeName))
  }

  def foldConstExpr(text: String): Option[Long] = scala.util.Try {
    val s = text.trim
    var pos = 0
    def skip(): Unit = while (pos < s.length && s.charAt(pos).isWhitespace) pos += 1
    def peekIs(tok: String): Boolean = { skip(); s.startsWith(tok, pos) }
    def eat(tok: String): Boolean = if (peekIs(tok)) { pos += tok.length; true } else false
    def primary(): Long = {
      skip()
      if (eat("(")) { val v = shift(); if (!eat(")")) throw new RuntimeException("paren"); v }
      else if (eat("-")) -unary()
      else if (eat("+")) unary()
      else {
        val m = """^(0[xX][0-9a-fA-F]+|[0-9]+)[uUlL]*""".r.findFirstMatchIn(s.substring(pos)).getOrElse(throw new RuntimeException("num"))
        pos += m.end
        val lit = m.group(1)
        if (lit.startsWith("0x") || lit.startsWith("0X")) java.lang.Long.parseLong(lit.substring(2), 16) else lit.toLong
      }
    }
    def unary(): Long = primary()
    def mul(): Long = {
      var v = unary()
      var go = true
      while (go) {
        if (eat("*")) v = v * unary()
        else if (peekIs("/")) { pos += 1; val d = unary(); if (d == 0) throw new RuntimeException("div0"); v = v / d }
        else if (peekIs("%")) { pos += 1; val d = unary(); if (d == 0) throw new RuntimeException("mod0"); v = v % d }
        else go = false
      }
      v
    }
    def add(): Long = {
      var v = mul()
      var go = true
      while (go) {
        if (eat("+")) v = v + mul()
        else if (eat("-")) v = v - mul()
        else go = false
      }
      v
    }
    def shift(): Long = {
      var v = add()
      var go = true
      while (go) {
        if (eat("<<")) v = v << add().toInt
        else if (eat(">>")) v = v >> add().toInt
        else go = false
      }
      v
    }
    val r = shift()
    skip()
    if (pos != s.length) throw new RuntimeException("trailing")
    r
  }.toOption

  lazy val globalConstIntValues: Map[String, Int] = {
    val pairs = cpg.call.name("<operator>.assignment").l.flatMap { a =>
      val args = a.argument.l
      if (args.size == 2) {
        val nameOpt = args(0) match {
          case i: Identifier => Some(i.name.stripPrefix("<global> "))
          case _ => None
        }
        val valueOpt = args(1) match {
          case lit: Literal =>
            scala.util.Try(lit.code.trim.stripSuffix("L").stripSuffix("U").stripSuffix("l").stripSuffix("u").toInt).toOption
          case _ => None
        }
        for { n <- nameOpt; v <- valueOpt } yield (n, v)
      } else None
    }
    pairs.groupBy(_._1).collect { case (k, vs) if vs.map(_._2).distinct.size == 1 => k -> vs.head._2 }
  }

  def substituteKnownMacros(text: String): String =
    """[A-Za-z_][A-Za-z0-9_]*""".r.replaceAllIn(text, m => MacroConstants.valueOf(m.matched).map(_.toString).getOrElse(m.matched))

  def firstArrayDim(typeText: String): Option[Int] = {
    val open = typeText.indexOf('[')
    if (open < 0) None
    else {
      var depth = 0
      var i = open
      var close = -1
      while (i < typeText.length && close < 0) {
        typeText.charAt(i) match {
          case '[' => depth += 1
          case ']' => depth -= 1; if (depth == 0) close = i
          case _ =>
        }
        i += 1
      }
      if (close < 0) None
      else {
        val dimText = typeText.substring(open + 1, close)
        foldConstExpr(dimText).orElse(foldConstExpr(substituteKnownMacros(dimText)))
          .orElse(globalConstIntValues.get(dimText.trim).map(_.toLong))
          .filter(v => v > 0 && v <= Int.MaxValue).map(_.toInt)
      }
    }
  }

  def newArrayCount(rhsCall: Call): Option[Int] = {
    val code = rhsCall.code
    val open = code.indexOf('[')
    val close = code.lastIndexOf(']')
    val folded =
      if (open >= 0 && close > open)
        foldConstExpr(code.substring(open + 1, close)).filter(v => v > 0 && v <= Int.MaxValue).map(_.toInt)
      else None
    folded.orElse(rhsCall.ast.isLiteral.code.headOption.flatMap(c => scala.util.Try(c.toInt).toOption))
  }

  def resolveBracketSizeText(sizeText: String): Option[Int] = {
    val trimmed = sizeText.trim
    scala.util.Try(trimmed.toInt).toOption.orElse {
      """^sizeof\(\s*([A-Za-z_][A-Za-z0-9_]*)\s*\)$""".r.findFirstMatchIn(trimmed).flatMap { mm =>
        val typeName = mm.group(1)
        fixedWidthTypeByteSizes.get(typeName.replaceAll("\\s+", "").toLowerCase).orElse(structMemberByteSize(typeName))
      }
    }
  }
  def declaredArrayByteSizeFromType(typeFullNameText: String): Option[Int] =
    """^(.*?)\s*\[(.+)\]$""".r.findFirstMatchIn(typeFullNameText.trim).flatMap { mm =>
      val baseType = mm.group(1).replaceAll("\\s+", "").toLowerCase
      for {
        elemSize <- fixedWidthTypeByteSizes.get(baseType)
        count <- resolveBracketSizeText(mm.group(2))
      } yield elemSize * count
    }
  def placementNewDestCapacity(identName: String, m: Method, beforeLine: Int, seen: Set[String] = Set.empty): Option[Int] = {
    if (seen.contains(identName)) None
    else {
      val direct = m.local.name(identName).typeFullName.l.headOption.flatMap(declaredArrayByteSizeFromType)
      direct.orElse(declaredCapacity(identName, m, beforeLine)).orElse {
        val assigns = allAssignmentCallsInMethod(m)
          .filter(_.argument.l.headOption.exists { case id: Identifier => id.name == identName; case _ => false })
          .sortBy(_.lineNumber.getOrElse(Int.MaxValue))
        assigns.lastOption.flatMap(_.argument.l.drop(1).headOption).flatMap {
          case rhsIdent: Identifier => placementNewDestCapacity(rhsIdent.name, m, beforeLine, seen + identName)
          case _ => None
        }
      }
    }
  }

  def sizeofStructArg(sizeofArg: Expression): Option[Int] = sizeofArg match {
    case c: Call if c.name == "<operator>.indirection" =>
      c.argument.l.headOption.collect { case i: Identifier => i }.flatMap { i =>
        i.method.local.name(i.name).typeFullName.l.headOption.flatMap(structMemberByteSize)
      }
    case i: Identifier =>
      i.method.local.name(i.name).typeFullName.l.headOption.flatMap(structMemberByteSize)
        .orElse(structMemberByteSize(i.name))
    case _ => None
  }

  def fieldCapacity(typeName: String, fieldName: String): Option[Int] =
    resolveStructTypeDecl(typeName).flatMap(_.member.name(fieldName).typeFullName.l.headOption).flatMap { mt =>
      val trimmed = mt.trim
      val dims = """\[([^\[\]]+)\]""".r.findAllMatchIn(trimmed).map(_.group(1)).toList
        .map(d => firstArrayDim("[" + d + "]").orElse("""^\d+$""".r.findFirstIn(d.trim).map(_.toInt)))
      if (dims.isEmpty || dims.exists(_.isEmpty)) None
      else {
        val baseType = """\[[^\[\]]+\]""".r.replaceAllIn(trimmed, "").replaceAll("\\s+", "").toLowerCase
        fixedWidthTypeByteSizes.get(baseType).map(_ * dims.map(_.get).product)
      }
    }

  def fieldAccessDestCap(destExpr: Expression, m: Method): Option[Int] = destExpr match {
    case fa: Call if fa.name == "<operator>.indirectFieldAccess" || fa.name == "<operator>.fieldAccess" =>
      for {
        fieldName <- fa.argument.l.drop(1).headOption.collect { case f: FieldIdentifier => f.canonicalName }
        baseIdent <- fa.argument.l.headOption.collect { case i: Identifier => i }
        baseType <- m.local.name(baseIdent.name).typeFullName.l.headOption
          .orElse(m.parameter.name(baseIdent.name).typeFullName.l.headOption)
        cap <- fieldCapacity(baseType, fieldName)
      } yield cap
    case _ => None
  }

  def sizeofFieldAccess(sizeofArg: Expression): Option[Int] = sizeofArg match {
    case fa: Call if fa.name == "<operator>.indirectFieldAccess" || fa.name == "<operator>.fieldAccess" =>
      fieldAccessDestCap(fa, fa.method)
    case _ => None
  }

  val oneByteElementTypes =
    Set("char", "unsignedchar", "signedchar", "uint8_t", "int8_t", "u_char", "u_int8_t", "__uint8_t", "byte")

  def isMallocOrAllocaDerived(identName: String, m: Method, beforeLine: Int = Int.MaxValue, depth: Int = 0): Boolean = {
    if (depth > 15) false
    else {
      val assigns = assignsIncludingAliases(identName, m, beforeLine)
      val allocatorNames = Set(
        "malloc", "OPENSSL_malloc", "OPENSSL_zalloc", "CRYPTO_malloc", "app_malloc",
        "OPENSSL_secure_malloc", "OPENSSL_secure_zalloc", "CRYPTO_secure_malloc",
        "alloca", "_alloca", "ALLOCA", "calloc", "OPENSSL_calloc", "<operator>.new",
        "av_malloc", "av_mallocz", "av_calloc", "av_malloc_array", "av_mallocz_array",
        "av_memdup", "av_realloc", "av_realloc_array"
      )
      val lastAssign = assigns.sortBy(_.lineNumber.getOrElse(Int.MaxValue)).lastOption
      val viaLocalOrReturnValue = lastAssign.flatMap(a => a.argument.l.drop(1).headOption.map(unwrapCast)).exists {
        case rhsCall: Call if allocatorNames.contains(rhsCall.name) => true
        case rhsIdent: Identifier =>
          val isReference = (m.local.name(identName).typeFullName.headOption orElse m.parameter.name(identName).typeFullName.headOption).exists(_.endsWith("&"))
          val nextBound = if (isReference) beforeLine else lastAssign.flatMap(_.lineNumber).getOrElse(Int.MinValue)
          isMallocOrAllocaDerived(rhsIdent.name, m, nextBound, depth + 1)
        case derefCall: Call if derefCall.name == "<operator>.indirection" && derefCall.argument.l.size == 1 =>
          derefCall.argument(1) match {
            case ptrIdent: Identifier =>
              val beforeLine = lastAssign.flatMap(_.lineNumber).getOrElse(Int.MinValue)
              resolvesAddressOfTarget(ptrIdent.name, m).exists { baseVar =>
                isMallocOrAllocaDerived(baseVar, m, beforeLine, depth + 1)
              } || {
                val paramIndexOpt = resolvesToParamName(ptrIdent.name, m).flatMap(pn => m.parameter.name(pn).index.headOption)
                paramIndexOpt.exists { paramIndex =>
                  val callSites = if (totalParameterCount <= adaptiveThreshold) callInCached(m) ++ virtualCallSitesInto(m) ++ virtualDispatchCallSitesInto(m) else callInCached(m)
                  callSites.nonEmpty && callSites.forall { call =>
                    call.argument.l.collectFirst { case e: Expression if e.argumentIndex == paramIndex => e }.exists {
                      case addrOf: Call if addrOf.name == "<operator>.addressOf" && addrOf.argument.l.size == 1 =>
                        addrOf.argument(1) match {
                          case callerIdent: Identifier =>
                            isMallocOrAllocaDerived(callerIdent.name, call.method, call.lineNumber.getOrElse(Int.MaxValue), depth + 1)
                          case _ => false
                        }
                      case _ => false
                    }
                  }
                }
              }
            case _ => false
          }
        case fieldAccessCall: Call if fieldAccessCall.name == "<operator>.fieldAccess" =>
          resolvesUnionFieldAlias(fieldAccessCall, m, lastAssign.flatMap(_.lineNumber).getOrElse(Int.MinValue)).exists { baseVar =>
            isMallocOrAllocaDerived(baseVar, m, lastAssign.flatMap(_.lineNumber).getOrElse(Int.MinValue), depth + 1)
          }
        case rhsCall: Call =>
          rhsCall.callee.headOption.exists { calleeM =>
            calleeM.methodReturn.toReturn.astChildren.l.collect { case i: Identifier => i }
              .exists(i => isMallocOrAllocaDerived(i.name, calleeM, Int.MaxValue, depth + 1))
          }
        case _ => false
      }
      lazy val viaParam = {
        val paramIndexOpt = m.parameter.name(identName).index.headOption
        paramIndexOpt.exists { paramIndex =>
          val callSites = if (totalParameterCount <= adaptiveThreshold) callInCached(m) ++ virtualCallSitesInto(m) ++ virtualDispatchCallSitesInto(m) else callInCached(m)
          callSites.nonEmpty && callSites.forall { call =>
            call.argument.l.collectFirst { case e: Expression if e.argumentIndex == paramIndex => e }.exists {
              case i: Identifier => isMallocOrAllocaDerived(i.name, call.method, call.lineNumber.getOrElse(Int.MaxValue), depth + 1)
              case _ => false
            }
          }
        }
      }
      viaLocalOrReturnValue || (lastAssign.isEmpty && viaParam)
    }
  }

  def isOneByteElementArray(identName: String, m: Method, seen: Set[String] = Set.empty): Boolean = {
    if (seen.contains(identName)) false
    else {
      def oneByteElementType(t: String): Boolean =
        """^(.*)\[[^\[\]]*\]$""".r.findFirstMatchIn(t.trim).exists { mm =>
          oneByteElementTypes.contains(mm.group(1).replaceAll("\\s+", "").toLowerCase)
        }
      val direct = m.local.name(identName).typeFullName.l.headOption.exists(oneByteElementType) ||
        m.parameter.name(identName).typeFullName.l.headOption.exists(oneByteElementType)
      if (direct) true
      else {
        val assigns = allAssignmentCallsInMethod(m).filter { a =>
          a.argument.l.headOption.exists { case id: Identifier => id.name == identName; case _ => false }
        }
        assigns.lastOption.flatMap(a => a.argument.l.drop(1).headOption).exists {
          case rhsIdent: Identifier => isOneByteElementArray(rhsIdent.name, m, seen + identName)
          case _ => false
        }
      }
    }
  }

  lazy val pointerCallSites: List[Call] = cpg.call.filter(_.name == "<operator>.pointerCall").l

  def virtualCallSitesInto(m: Method): List[Call] =
    pointerCallSites.filter { pc =>
      pc.receiver.headOption.collect { case i: Identifier => i.name }.exists { ptrName =>
        val ownerMethod = pc.method
        allAssignmentCallsInMethod(ownerMethod)
          .filter(_.argument.l.headOption.exists { case i: Identifier => i.name == ptrName; case _ => false })
          .sortBy(_.lineNumber.getOrElse(Int.MaxValue))
          .lastOption
          .flatMap(_.argument.l.drop(1).headOption)
          .collect { case mr: MethodRef => mr.methodFullName }
          .contains(m.fullName)
      }
    }

  def extractConstructedClassName(rhs: Expression): Option[String] = rhs match {
    case c: Call if c.name == "<operator>.new" =>
      c.argument.l.headOption.flatMap { arg =>
        arg.ast.isCall.filterNot(_.name.startsWith("<operator>")).l.headOption.map(_.name.split("\\.").last)
      }
    case c: Call if !c.name.startsWith("<operator>") => Some(c.name.split("\\.").last)
    case _ => None
  }

  lazy val methodsByName: Map[String, List[Method]] = cpg.method.l.groupBy(_.name)

  def resolvedVirtualCallee(call: Call): List[Method] =
    if (call.dispatchType != "DYNAMIC_DISPATCH" || call.callee.l.exists(_.ast.isCall.nonEmpty)) Nil
    else {
      val namespacePrefix = call.methodFullName.split("\\.").dropRight(2).mkString(".")
      call.receiver.headOption.collect { case i: Identifier => i }.toList.flatMap { recv =>
        allAssignmentCallsInMethod(call.method)
          .filter(_.argument.l.headOption.exists { case i: Identifier => i.name == recv.name; case _ => false })
          .sortBy(_.lineNumber.getOrElse(Int.MaxValue))
          .lastOption
          .flatMap(_.argument.l.drop(1).headOption)
          .flatMap(extractConstructedClassName)
          .toList
          .flatMap { className =>
            methodsByName.getOrElse(call.name, Nil).filter { m =>
              val segs = m.fullName.split("\\.")
              segs.contains(className) && (namespacePrefix.isEmpty || m.fullName.startsWith(namespacePrefix + "."))
            }
          }
      }
    }

  lazy val dynamicDispatchCallsByName: Map[String, List[Call]] =
    cpg.call.l.filter(_.dispatchType == "DYNAMIC_DISPATCH").groupBy(_.name)

  def virtualDispatchCallSitesInto(m: Method): List[Call] =
    dynamicDispatchCallsByName.getOrElse(m.name, Nil)
      .filter(call => resolvedVirtualCallee(call).exists(_.fullName == m.fullName))

  val resolvesAddressOfTargetMemo: scala.collection.mutable.Map[(String, Long), Option[String]] = scala.collection.mutable.Map.empty
  def resolvesAddressOfTarget(identName: String, m: Method): Option[String] =
    resolvesAddressOfTargetMemo.getOrElseUpdate((identName, m.id()), {
      allAssignmentCallsInMethod(m)
        .filter(_.argument.l.headOption.exists { case i: Identifier => i.name == identName; case _ => false })
        .sortBy(_.lineNumber.getOrElse(Int.MaxValue))
        .lastOption
        .flatMap(_.argument.l.drop(1).headOption)
        .collect {
          case c: Call if c.name == "<operator>.addressOf" && c.argument.l.size == 1 =>
            c.argument(1) match { case i: Identifier => Some(i.name); case _ => None }
        }.flatten
    })

  def resolvesToParamName(identName: String, m: Method, depth: Int = 0): Option[String] = {
    if (depth > 10) None
    else if (m.parameter.name(identName).nonEmpty) Some(identName)
    else
      allAssignmentCallsInMethod(m)
        .filter(_.argument.l.headOption.exists { case i: Identifier => i.name == identName; case _ => false })
        .sortBy(_.lineNumber.getOrElse(Int.MaxValue))
        .lastOption
        .flatMap(_.argument.l.drop(1).headOption.map(unwrapCast))
        .collect { case i: Identifier if i.name != identName => i.name }
        .flatMap(resolvesToParamName(_, m, depth + 1))
  }

  val allAssignmentCallsInMethodMemo: scala.collection.mutable.Map[Long, List[Call]] = scala.collection.mutable.Map.empty
  def allAssignmentCallsInMethod(m: Method): List[Call] =
    allAssignmentCallsInMethodMemo.getOrElseUpdate(m.id(), m.ast.isCall.filter(_.name == "<operator>.assignment").l)

  val mutatingOpNames: Set[String] = Set(
    "<operator>.postIncrement", "<operator>.preIncrement",
    "<operator>.postDecrement", "<operator>.preDecrement",
    "<operator>.assignmentPlus", "<operator>.assignmentMinus",
    "<operator>.assignmentMultiplication", "<operator>.assignmentDivision"
  )
  val mutatingCallsInMethodMemo: scala.collection.mutable.Map[Long, List[Call]] = scala.collection.mutable.Map.empty
  def mutatingCallsInMethod(m: Method): List[Call] =
    mutatingCallsInMethodMemo.getOrElseUpdate(m.id(), m.ast.isCall.filter(c => mutatingOpNames.contains(c.name)).l)

  val addressTakenArgCallsInMethodMemo: scala.collection.mutable.Map[Long, List[Call]] = scala.collection.mutable.Map.empty
  def addressTakenArgCallsInMethod(m: Method): List[Call] =
    addressTakenArgCallsInMethodMemo.getOrElseUpdate(m.id(), m.ast.isCall.filter { c =>
      c.name != "<operator>.addressOf" && c.argument.l.exists {
        case a: Call => a.name == "<operator>.addressOf"
        case _ => false
      }
    }.l)
  def identNameHasAddressTaken(identName: String, m: Method): Boolean =
    addressTakenArgCallsInMethod(m).exists { c =>
      c.argument.l.exists {
        case a: Call if a.name == "<operator>.addressOf" =>
          a.argument.l.headOption.exists { case i: Identifier => i.name == identName; case _ => false }
        case _ => false
      }
    }

  val distinctIdentifierNamesInMethodMemo: scala.collection.mutable.Map[Long, List[String]] = scala.collection.mutable.Map.empty
  def distinctIdentifierNamesInMethod(m: Method): List[String] =
    distinctIdentifierNamesInMethodMemo.getOrElseUpdate(m.id(), m.ast.isIdentifier.name.l.distinct)

  val callInMemo: scala.collection.mutable.Map[Long, List[Call]] = scala.collection.mutable.Map.empty
  def callInCached(m: Method): List[Call] = callInMemo.getOrElseUpdate(m.id(), m.callIn.l)

  val aliasNamesForMemo: scala.collection.mutable.Map[(String, Long), Set[String]] = scala.collection.mutable.Map.empty
  def aliasNamesFor(identName: String, m: Method): Set[String] =
    aliasNamesForMemo.getOrElseUpdate((identName, m.id()),
      distinctIdentifierNamesInMethod(m)
        .filter(n => n != identName && resolvesAddressOfTarget(n, m).contains(identName))
        .toSet)

  def assignsIncludingAliases(identName: String, m: Method, beforeLine: Int): List[Call] = {
    val aliases = aliasNamesFor(identName, m)
    allAssignmentCallsInMethod(m).filter { a =>
      a.lineNumber.getOrElse(Int.MaxValue) < beforeLine &&
        a.argument.l.headOption.exists {
          case id: Identifier => id.name == identName
          case derefCall: Call if derefCall.name == "<operator>.indirection" && derefCall.argument.l.size == 1 =>
            derefCall.argument(1) match { case i: Identifier => aliases.contains(i.name); case _ => false }
          case _ => false
        }
    }
  }

  val isUnionTypeMemo: scala.collection.mutable.Map[String, Boolean] = scala.collection.mutable.Map.empty
  def isUnionType(typeFullName: String): Boolean =
    isUnionTypeMemo.getOrElseUpdate(typeFullName,
      cpg.typeDecl.filter(_.fullName == typeFullName).code.headOption.exists { c =>
        c.replaceFirst("(?s)^\\s*typedef\\s+", "").trim.startsWith("union")
      })

  def resolvesUnionFieldAlias(fieldAccessCall: Call, m: Method, beforeLine: Int): Option[String] = {
    val args = fieldAccessCall.argument.l
    if (args.size != 2) None
    else (args(0), args(1)) match {
      case (baseIdent: Identifier, fieldId: FieldIdentifier) =>
        val isUnion = m.local.name(baseIdent.name).typeFullName.headOption.exists(isUnionType)
        if (!isUnion) None
        else
          allAssignmentCallsInMethod(m)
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

  val declaredCapacityMemo: scala.collection.mutable.Map[(String, Long, Int), Int] = scala.collection.mutable.Map.empty
  val declaredCapacityMemoNoneAt = scala.collection.mutable.Map.empty[(String, Long, Int), Int]
  def declaredCapacity(identName: String, m: Method, sinkLine: Int, depth: Int = 0): Option[Int] = {
    val memoKey = (identName, m.id(), sinkLine)
    declaredCapacityMemo.get(memoKey) match {
      case cached @ Some(_) => cached
      case None if declaredCapacityMemoNoneAt.get(memoKey).exists(_ <= depth) => None
      case None => declaredCapacityUncached(identName, m, sinkLine, depth) match {
        case result @ Some(v) => declaredCapacityMemo(memoKey) = v; result
        case none => declaredCapacityMemoNoneAt(memoKey) = depth; none
      }
    }
  }

  def declaredCapacityUncached(identName: String, m: Method, sinkLine: Int, depth: Int): Option[Int] = {
    if (depth > 25) None
    else {
      val localCandidates = m.local.name(identName).l
      val scopedLocal = localCandidates.filter(_.lineNumber.getOrElse(Int.MaxValue) <= sinkLine)
        .sortBy(_.lineNumber.getOrElse(Int.MinValue)).lastOption
        .orElse(localCandidates.headOption)
      def extractArrayDims(t: String): Option[Int] = {
        val dims = """\[([^\[\]]+)\]""".r.findAllMatchIn(t).map(_.group(1)).toList
          .map(d => firstArrayDim("[" + d + "]").orElse("""^\d+$""".r.findFirstIn(d.trim).map(_.toInt)))
        if (dims.isEmpty || dims.exists(_.isEmpty)) None else Some(dims.map(_.get).product)
      }
      val arraySize = scopedLocal.map(_.typeFullName).flatMap(extractArrayDims)
      val paramArraySize =
        if (arraySize.isDefined) None
        else m.parameter.name(identName).l.headOption.map(_.typeFullName).flatMap(extractArrayDims)
      if (arraySize.isDefined) arraySize
      else if (paramArraySize.isDefined) paramArraySize
      else {
        val assigns = assignsIncludingAliases(identName, m, sinkLine)
        val liveAssigns = assigns.filter(a => branchStatus(a) != Dead)
        val hasRealBranchAmbiguity = liveAssigns.exists(a => branchStatus(a) == RealBranch)
        val candidateAssigns = if (hasRealBranchAmbiguity) liveAssigns else liveAssigns.lastOption.toList
        val resolved = candidateAssigns.flatMap { a =>
          val assignLine = a.lineNumber.getOrElse(Int.MinValue)
          val possiblyMutatedBeforeSink = m.ast.isCall.l.exists { c =>
            val cLine = c.lineNumber.getOrElse(Int.MinValue)
            c.name != "<operator>.assignment" && !c.name.startsWith("<operator>") &&
              cLine > assignLine && cLine < sinkLine &&
              c.argument.l.exists {
                case addrOf: Call if addrOf.name == "<operator>.addressOf" =>
                  addrOf.ast.isIdentifier.name.l.contains(identName)
                case _ => false
              }
          }
          if (possiblyMutatedBeforeSink) None
          else {
            val rhsOpt = a.argument.l.drop(1).headOption.map(unwrapCast)
            rhsOpt.flatMap {
              case rhsCall: Call if rhsCall.name == "<operator>.new" =>
                for {
                  count <- newArrayCount(rhsCall)
                  elemTypeName <- rhsCall.ast.isIdentifier.name.headOption
                  elemSize <- fixedWidthTypeByteSizes.get(elemTypeName.replaceAll("\\s+", "").toLowerCase)
                    .orElse(structMemberByteSize(elemTypeName))
                } yield count * elemSize
              case rhsCall: Call if Set(
                "malloc", "OPENSSL_malloc", "OPENSSL_zalloc", "CRYPTO_malloc", "app_malloc",
                "OPENSSL_secure_malloc", "OPENSSL_secure_zalloc", "CRYPTO_secure_malloc",
                "alloca", "_alloca", "ALLOCA", "av_malloc", "av_mallocz"
              ).contains(rhsCall.name) =>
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
              case rhsIdent: Identifier =>
                val isReference = (m.local.name(identName).typeFullName.headOption orElse m.parameter.name(identName).typeFullName.headOption).exists(_.endsWith("&"))
                declaredCapacity(rhsIdent.name, m, if (isReference) sinkLine else assignLine, depth + 1)
              case derefCall: Call if derefCall.name == "<operator>.indirection" && derefCall.argument.l.size == 1 =>
                derefCall.argument(1) match {
                  case ptrIdent: Identifier =>
                    resolvesAddressOfTarget(ptrIdent.name, m)
                      .flatMap(baseVar => declaredCapacity(baseVar, m, assignLine, depth + 1))
                      .orElse {
                        val paramIndexOpt = resolvesToParamName(ptrIdent.name, m).flatMap(pn => m.parameter.name(pn).index.headOption)
                        paramIndexOpt.flatMap { paramIndex =>
                          val callSites = if (totalParameterCount <= adaptiveThreshold) callInCached(m) ++ virtualCallSitesInto(m) ++ virtualDispatchCallSitesInto(m) else callInCached(m)
                          if (callSites.isEmpty) None
                          else {
                            val resolvedPrefix = callSites.iterator.map { call =>
                              call.argument.l.collectFirst { case e: Expression if e.argumentIndex == paramIndex => e }.flatMap {
                                case addrOf: Call if addrOf.name == "<operator>.addressOf" && addrOf.argument.l.size == 1 =>
                                  addrOf.argument(1) match {
                                    case callerIdent: Identifier =>
                                      declaredCapacityCrossFn(callerIdent.name, call.method, call.lineNumber.getOrElse(Int.MaxValue), depth + 1)
                                    case _ => None
                                  }
                                case _ => None
                              }
                            }.takeWhile(_.isDefined).toList
                            if (resolvedPrefix.size == callSites.size) Some(resolvedPrefix.flatten.min) else None
                          }
                        }
                      }
                  case _ => None
                }
              case fieldAccessCall: Call if fieldAccessCall.name == "<operator>.fieldAccess" =>
                resolvesUnionFieldAlias(fieldAccessCall, m, assignLine)
                  .flatMap(baseVar => declaredCapacity(baseVar, m, assignLine, depth + 1))
              case _ => None
            }
          }
        }
        if (resolved.isEmpty) None else Some(resolved.min)
      }
    }
  }

  val declaredCapacityCrossFnMemo: scala.collection.mutable.Map[(String, Long, Int), Int] = scala.collection.mutable.Map.empty
  val declaredCapacityCrossFnMemoNoneAt = scala.collection.mutable.Map.empty[(String, Long, Int), Int]
  def declaredCapacityCrossFn(identName: String, m: Method, sinkLine: Int, depth: Int = 0): Option[Int] = {
    val memoKey = (identName, m.id(), sinkLine)
    declaredCapacityCrossFnMemo.get(memoKey) match {
      case cached @ Some(_) => cached
      case None if declaredCapacityCrossFnMemoNoneAt.get(memoKey).exists(_ <= depth) => None
      case None => declaredCapacityCrossFnUncached(identName, m, sinkLine, depth) match {
        case result @ Some(v) => declaredCapacityCrossFnMemo(memoKey) = v; result
        case none => declaredCapacityCrossFnMemoNoneAt(memoKey) = depth; none
      }
    }
  }

  def declaredCapacityCrossFnUncached(identName: String, m: Method, sinkLine: Int, depth: Int): Option[Int] =
    declaredCapacity(identName, m, sinkLine).orElse {
      if (depth > 25) None
      else {
        val viaParam = {
          val paramIndexOpt = m.parameter.name(identName).index.headOption
          paramIndexOpt.flatMap { paramIndex =>
            val callSites = if (totalParameterCount <= adaptiveThreshold) callInCached(m) ++ virtualCallSitesInto(m) ++ virtualDispatchCallSitesInto(m) else callInCached(m)
            if (callSites.isEmpty) None
            else {
              val resolvedPrefix = callSites.iterator.map { call =>
                call.argument.l.collectFirst { case e: Expression if e.argumentIndex == paramIndex => e }
                  .flatMap {
                    case i: Identifier =>
                      val callLine = call.lineNumber.getOrElse(Int.MaxValue)
                      resolveStrlenOfBuffer(i.name, call.method, callLine)
                        .orElse(declaredCapacityCrossFn(i.name, call.method, callLine, depth + 1))
                    case _ => None
                  }
              }.takeWhile(_.isDefined).toList
              if (resolvedPrefix.size == callSites.size)
                Some(resolvedPrefix.flatten.min)
              else None
            }
          }
        }
        viaParam.orElse {
          val assigns = allAssignmentCallsInMethod(m).filter { a =>
            a.argument.l.headOption.exists(t => t.isIdentifier && t.code == identName) &&
              a.lineNumber.getOrElse(Int.MaxValue) < sinkLine
          }
          assigns.lastOption.flatMap(_.argument.l.drop(1).headOption).flatMap {
            case callExpr: Call =>
              callExpr.callee.headOption.flatMap { calleeM =>
                val returnExprs = calleeM.methodReturn.toReturn.astChildren.l
                val resolved = returnExprs.flatMap {
                  case i: Identifier =>
                    declaredCapacityCrossFn(i.name, calleeM, callExpr.lineNumber.getOrElse(Int.MaxValue), depth + 1)
                  case _ => None
                }
                if (resolved.size == returnExprs.size && resolved.nonEmpty) Some(resolved.min) else None
              }
            case _ => None
          }
        }
      }
    }

  def declaredElementCapacity(identName: String, m: Method, sinkLine: Int): Option[Int] = {
    val raw = declaredCapacityCrossFn(identName, m, sinkLine)
    if (isMallocOrAllocaDerived(identName, m, sinkLine)) {
      for {
        byteCount <- raw
        elemSize <- elementTypeByteSize(identName, m)
      } yield byteCount / elemSize
    } else raw
  }

  def unwrapCast(e: Expression): Expression = e match {
    case c: Call if c.name == "<operator>.cast" && c.argument.l.size == 2 => c.argument(2)
    case other => other
  }

  def isGreaterThanLenVsParam(cond: Expression, lenVarName: String, params: Set[String]): Option[String] = cond match {
    case c: Call if c.name == "<operator>.logicalOr" && c.argument.l.size == 2 =>
      isGreaterThanLenVsParam(c.argument(1), lenVarName, params)
        .orElse(isGreaterThanLenVsParam(c.argument(2), lenVarName, params))
    case c: Call if c.name == "<operator>.greaterThan" && c.argument.l.size == 2 =>
      val lhs = unwrapCast(c.argument(1))
      val rhs = unwrapCast(c.argument(2))
      (lhs, rhs) match {
        case (l: Identifier, r: Identifier) if l.name == lenVarName && params.contains(r.name) => Some(r.name)
        case _ => None
      }
    case c: Call if c.name == "<operator>.lessThan" && c.argument.l.size == 2 =>
      val lhs = unwrapCast(c.argument(1))
      val rhs = unwrapCast(c.argument(2))
      (lhs, rhs) match {
        case (l: Identifier, r: Identifier) if r.name == lenVarName && params.contains(l.name) => Some(l.name)
        case _ => None
      }
    case _ => None
  }

  def isBoundedByParameterCheck(lenVarName: String, m: Method, sinkLine: Int): Boolean = {
    val params = m.parameter.name.l.toSet
    m.ast.isControlStructure.l.exists { ifStmt =>
      val ifLine = ifStmt.lineNumber.getOrElse(Int.MaxValue)
      ifLine < sinkLine &&
        ifStmt.condition.l.headOption.flatMap(c => isGreaterThanLenVsParam(c.asInstanceOf[Expression], lenVarName, params)).exists { capName =>
          val clampAssigns = ifStmt.whenTrue.ast.isCall.filter(_.name == "<operator>.assignment").l.filter { a =>
            a.argument.l.headOption.exists { case i: Identifier => i.name == lenVarName; case _ => false }
          }
          val clamps = clampAssigns.exists { a =>
            a.argument.l.drop(1).headOption.exists { case i: Identifier => i.name == capName; case _ => false }
          }
          val guards = ifStmt.whenTrue.ast.isReturn.nonEmpty
          if (!(clamps || guards)) false
          else {
            val clampAssignIds = clampAssigns.map(_.id()).toSet
            val reassignedAfter = allAssignmentCallsInMethod(m).exists { a =>
              !clampAssignIds.contains(a.id()) &&
                a.argument.l.headOption.exists { case i: Identifier => i.name == lenVarName; case _ => false } &&
                a.lineNumber.getOrElse(Int.MinValue) > ifLine &&
                a.lineNumber.getOrElse(Int.MaxValue) < sinkLine
            }
            !reassignedAfter
          }
        }
    }
  }

  def strlenMatchedAllocation(destCode: String, srcName: String, m: Method, sinkLine: Int): Boolean = {
    val allAssigns = allAssignmentCallsInMethod(m).filter { a =>
      a.argument.l.headOption.exists(_.code == destCode)
    }
    val assigns = allAssigns.filter(_.lineNumber.getOrElse(Int.MaxValue) < sinkLine)
    assigns.sortBy(_.lineNumber.getOrElse(Int.MinValue)).lastOption.exists { a =>
      val assignLine = a.lineNumber.getOrElse(Int.MinValue)
      val reassignedBeforeSink = assigns.exists { a2 =>
        a2.id() != a.id() &&
          a2.lineNumber.getOrElse(Int.MinValue) > assignLine
      }
      if (reassignedBeforeSink) false
      else {
        a.argument.l.drop(1).headOption.exists {
          case rhsCall: Call if Set("malloc", "OPENSSL_malloc", "OPENSSL_zalloc", "CRYPTO_malloc", "app_malloc", "OPENSSL_secure_malloc", "OPENSSL_secure_zalloc", "CRYPTO_secure_malloc", "alloca", "_alloca", "ALLOCA", "jv_mem_alloc", "jv_mem_alloc_unguarded", "jv_mem_calloc", "jv_mem_calloc_unguarded").contains(rhsCall.name) =>
            rhsCall.argument.l.headOption.exists(resolvesToStrlenPlusMargin(_, srcName, m, assignLine))
          case _ => false
        }
      }
    }
  }

  def allocationSizeMatchesText(destCode: String, targetText: String, m: Method, sinkLine: Int): Boolean = {
    val allAssigns = allAssignmentCallsInMethod(m).filter { a =>
      a.argument.l.headOption.exists(_.code == destCode)
    }
    val assigns = allAssigns.filter(_.lineNumber.getOrElse(Int.MaxValue) < sinkLine)
    assigns.sortBy(_.lineNumber.getOrElse(Int.MinValue)).lastOption.exists { a =>
      val assignLine = a.lineNumber.getOrElse(Int.MinValue)
      val reassignedBeforeSink = assigns.exists(a2 => a2.id() != a.id() && a2.lineNumber.getOrElse(Int.MinValue) > assignLine)
      if (reassignedBeforeSink) false
      else {
        a.argument.l.drop(1).headOption.exists {
          case rhsCall: Call if Set("malloc", "OPENSSL_malloc", "OPENSSL_zalloc", "CRYPTO_malloc", "app_malloc", "OPENSSL_secure_malloc", "OPENSSL_secure_zalloc", "CRYPTO_secure_malloc", "alloca", "_alloca", "ALLOCA", "jv_mem_alloc", "jv_mem_alloc_unguarded", "jv_mem_calloc", "jv_mem_calloc_unguarded").contains(rhsCall.name) =>
            rhsCall.argument.l.headOption.exists(_.code == targetText)
          case _ => false
        }
      }
    }
  }

  def sizeofMatchesDestType(destArg: Expression, sizeExpr: Expression): Boolean = {
    val declaredTypeOpt: Option[String] = destArg match {
      case i: Identifier => Some(i.typeFullName.replace("*", "").trim)
      case addrOf: Call if addrOf.name == "<operator>.addressOf" && addrOf.argument.size == 1 =>
        addrOf.argument(1) match {
          case i: Identifier => Some(i.typeFullName.trim)
          case _             => None
        }
      case _ => None
    }
    val sizeofTypeOpt: Option[String] = sizeExpr match {
      case c: Call if c.name == "<operator>.sizeOf" =>
        c.argument.l.headOption.collect { case i: Identifier => i.name }
      case _ => None
    }
    (declaredTypeOpt, sizeofTypeOpt) match {
      case (Some(d), Some(s)) if d.nonEmpty && s.nonEmpty => d == s
      case _ => false
    }
  }

  def sizeArgHasStrlenPlusMargin(sizeExpr: Expression, srcName: String): Boolean = {
    def isStrlenOfSrc(e: Expression): Boolean = unwrapCast(e) match {
      case c: Call if c.name == "strlen" =>
        c.argument.l.headOption.exists { case i: Identifier => i.name == srcName; case _ => false }
      case _ => false
    }
    unwrapCast(sizeExpr) match {
      case c: Call if c.name == "<operator>.addition" && c.argument.l.size == 2 =>
        val args = c.argument.l
        (isStrlenOfSrc(args(0)) && literalIntValue(args(1)).exists(_ >= 1)) ||
          (isStrlenOfSrc(args(1)) && literalIntValue(args(0)).exists(_ >= 1))
      case _ => false
    }
  }

  def resolvesToStrlenPlusMargin(sizeExpr: Expression, srcName: String, m: Method, beforeLine: Int): Boolean = {
    if (sizeArgHasStrlenPlusMargin(sizeExpr, srcName)) true
    else sizeExpr match {
      case i: Identifier =>
        val assigns = allAssignmentCallsInMethod(m).filter { a =>
          a.argument.l.headOption.exists { case ii: Identifier => ii.name == i.name; case _ => false } &&
            a.lineNumber.getOrElse(Int.MaxValue) < beforeLine
        }
        assigns.sortBy(_.lineNumber.getOrElse(Int.MinValue)).lastOption.exists { a =>
          a.argument.l.drop(1).headOption.exists(rhs => sizeArgHasStrlenPlusMargin(rhs, srcName))
        }
      case _ => false
    }
  }

  def isProvablySafeUnboundedCopy(sinkExpr: Expression): Boolean = sinkExpr match {
    case srcIdent: Identifier =>
      sinkExpr.astParent match {
        case sinkCall: Call if List("strcpy", "wcscpy", "strcat", "wcscat").contains(sinkCall.name) =>
          val sinkLine = sinkCall.lineNumber.getOrElse(Int.MaxValue)
          sinkCall.argument.l.headOption.exists { destArg =>
            strlenMatchedAllocation(destArg.code, srcIdent.name, sinkCall.method, sinkLine)
          }
        case _ => false
      }
    case _ => false
  }

  def isProvablySafeSnprintfSizeof(sinkExpr: Expression): Boolean = sinkExpr match {
    case sizeofCall: Call if sizeofCall.name == "<operator>.sizeOf" && sizeofCall.argument.l.size == 1 =>
      sinkExpr.astParent match {
        case snprintfCall: Call if List("snprintf", "_snprintf", "vsnprintf", "_vsnprintf",
          "swprintf", "_snwprintf", "vswprintf", "_vswprintf").contains(snprintfCall.name) =>
          snprintfCall.argument.l.headOption.exists(_.code.trim == sizeofCall.argument(1).code.trim)
        case _ => false
      }
    case _ => false
  }
}
