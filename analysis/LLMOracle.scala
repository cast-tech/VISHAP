package io.joern.vishap.oracle

import io.shiftleft.codepropertygraph.generated.nodes.Method

object LLMOracle {
  final case class AmbiguousSite(
    file: String,
    line: Int,
    identName: String,
    enclosingMethod: String,
    methodLineStart: Int,
    methodLineEnd: Int,
    questionKind: String,
    attemptedContext: String
  )

  private def esc(s: String): String =
    s.replace("\\", "\\\\").replace("\"", "\\\"").replace("\n", " ").replace("\r", " ").replace("\t", " ")
      .map(c => if (c < 0x20) ' ' else c)

  val ambiguousSites: scala.collection.mutable.ListBuffer[AmbiguousSite] = scala.collection.mutable.ListBuffer.empty

  def recordAmbiguous(
      line: Int,
      identName: String,
      m: Method,
      questionKind: String,
      attemptedContext: String
  ): Unit =
    ambiguousSites += AmbiguousSite(
      m.file.name.headOption.getOrElse("?"), line, identName, m.fullName,
      m.lineNumber.getOrElse(line), m.lineNumberEnd.getOrElse(line),
      questionKind, attemptedContext
    )

  def writeAmbiguousSites(outFile: String): Unit = {
    if (outFile.nonEmpty) {
      val json = ambiguousSites.map { s =>
        s"""{"file":"${esc(s.file)}","line":${s.line},"ident_name":"${esc(s.identName)}",""" +
          s""""enclosing_method":"${esc(s.enclosingMethod)}",""" +
          s""""method_line_start":${s.methodLineStart},"method_line_end":${s.methodLineEnd},""" +
          s""""question_kind":"${esc(s.questionKind)}","attempted_context":"${esc(s.attemptedContext)}"}"""
      }.mkString("[", ",", "]")
      val writer = new java.io.BufferedWriter(new java.io.FileWriter(outFile))
      try writer.write(json)
      finally writer.close()
    }
    ambiguousSites.clear()
  }

  private val oracleFactsMutable: scala.collection.mutable.Map[(String, Int, String), Int] = scala.collection.mutable.Map.empty
  private val oracleResolvedKeys: scala.collection.mutable.Set[(String, Int, String)] = scala.collection.mutable.Set.empty

  private val factObjectRe = "\\{[^{}]*\\}".r
  private val fileFieldRe = "\"file\"\\s*:\\s*\"((?:[^\"\\\\]|\\\\.)*)\"".r
  private val lineFieldRe = "\"line\"\\s*:\\s*(-?\\d+)".r
  private val identFieldRe = "\"ident_name\"\\s*:\\s*\"((?:[^\"\\\\]|\\\\.)*)\"".r
  private val valueFieldRe = "\"resolved_value\"\\s*:\\s*(-?\\d+)".r
  private def unesc(s: String): String = s.replace("\\\"", "\"").replace("\\\\", "\\")

  def loadOracleFacts(path: String): Unit = {
    oracleFactsMutable.clear()
    oracleResolvedKeys.clear()
    if (path.nonEmpty) {
      val f = new java.io.File(path)
      if (f.exists() && f.isFile) {
        val text = scala.io.Source.fromFile(f).mkString
        factObjectRe.findAllIn(text).foreach { obj =>
          for {
            file <- fileFieldRe.findFirstMatchIn(obj).map(m => unesc(m.group(1)))
            line <- lineFieldRe.findFirstMatchIn(obj).map(m => m.group(1).toInt)
            ident <- identFieldRe.findFirstMatchIn(obj).map(m => unesc(m.group(1)))
            value <- valueFieldRe.findFirstMatchIn(obj).map(m => m.group(1).toInt)
          } oracleFactsMutable((file, line, ident)) = value
        }
      }
    }
  }

  def oracleLookup(identName: String, m: Method, sinkLine: Int): Option[Int] = {
    val key = (m.file.name.headOption.getOrElse("?"), sinkLine, identName)
    oracleFactsMutable.get(key).map { v => oracleResolvedKeys += key; v }
  }

  def wasOracleResolved(identName: String, m: Method, sinkLine: Int): Boolean =
    oracleResolvedKeys.contains((m.file.name.headOption.getOrElse("?"), sinkLine, identName))
}
