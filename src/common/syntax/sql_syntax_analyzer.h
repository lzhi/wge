/**
 * Copyright (c) 2024-2026 Stone Rhino and contributors.
 *
 * MIT License (http://opensource.org/licenses/MIT)
 *
 * Permission is hereby granted, free of charge, to any person obtaining a copy of this software and
 * associated documentation files (the "Software"), to deal in the Software without restriction,
 * including without limitation the rights to use, copy, modify, merge, publish, distribute,
 * sublicense, and/or sell copies of the Software, and to permit persons to whom the Software is
 * furnished to do so, subject to the following conditions:
 *
 * The above copyright notice and this permission notice shall be included in all copies or
 * substantial portions of the Software.
 *
 * THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR IMPLIED, INCLUDING BUT
 * NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND
 * NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM,
 * DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
 * OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE SOFTWARE.
 */
#pragma once

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <string_view>

#include "syntax_types.h"

namespace Wge {
namespace Common {
namespace Syntax {

/**
 * Dialect-aware, zero-heap-allocation SQL Lexer + Bounded Recursive-Descent AST Analyzer.
 *
 * Supports two production modes:
 * 1. analyzeInjection(): Web/API SQL injection detection across unquoted, single-quoted,
 *    double-quoted, and dollar-quoted host contexts. Strictly distinguishes data literals and
 *    English prose ("select the best option or update settings", "O'Brien") from real context
 *    breakout + executable SQL AST subtrees (tautologies, UNION SELECT, stacked DDL/DML,
 *    subqueries, time-blind / error-based / schema-probe payloads, MySQL conditional comment evasion).
 * 2. analyzeFullSql(): DB-Proxy full SQL statement audit (unbounded bulk SELECT *, missing WHERE
 *    on DELETE/UPDATE, schema dumps, file I/O, privilege escalation, stacked queries).
 */
class SqlSyntaxAnalyzer final {
public:
  enum class TokKind : uint8_t {
    Eof = 0,
    Ident,
    Number,
    HexLiteral,
    StringSingle,
    StringDouble,
    StringDollar,
    OpCompare, // =, !=, <>, <=>, <, >, <=, >=
    OpArith,   // +, -, *, /, %, ^, ~
    OpConcat,     // ||
    OpLogicalAnd, // &&
    OpBitwise,    // &, |
    OpTypeCast,   // :: (PostgreSQL cast)
    LParen,
    RParen,
    Comma,
    Semicolon,
    Dot,
    CommentEol, // -- or #
    // Key SQL keywords
    KwSelect,
    KwUnion,
    KwFrom,
    KwWhere,
    KwAnd,
    KwOr,
    KwXor,
    KwNot,
    KwLike,
    KwIn,
    KwExists,
    KwBetween,
    KwIs,
    KwNull,
    KwNullCheck, // NOTNULL, ISNULL (SQLite/MySQL)
    KwCollate,   // COLLATE
    KwTrue,
    KwFalse,
    KwOrder,
    KwGroup,
    KwBy,
    KwHaving,
    KwLimit,
    KwOffset,
    KwTop,
    KwFetch,
    KwInto,
    KwOutfile,
    KwDumpfile,
    KwAll,
    KwDistinct,
    KwCase,
    KwWhen,
    KwThen,
    KwElse,
    KwEnd,
    KwAs,
    KwDmlWrite,    // INSERT, UPDATE, DELETE, REPLACE, MERGE
    KwDdl,         // DROP, ALTER, CREATE, TRUNCATE, GRANT, REVOKE
    KwExec,        // EXEC, EXECUTE, CALL, DECLARE, WAITFOR, DELAY, COPY
    KwFuncTime,    // SLEEP, PG_SLEEP, BENCHMARK, DBMS_PIPE, DBMS_LOCK, RANDOMBLOB
    KwFuncErr,     // EXTRACTVALUE, UPDATEXML, EXP, FLOOR, GTID_SUBSET, CONVERT, CAST
    KwFuncSqlOnly, // FIND_IN_SET, LIKELIHOOD, UNLIKELY, JSON_VALID, DB_NAME, SUSER_SNAME,
                   // SQLITE_COMPILEOPTION_USED, SQLITE_COMPILEOPTION_GET, SQLITE_VERSION
    KwFuncStr,     // CHAR, CHR, CONCAT, CONCAT_WS, GROUP_CONCAT, SUBSTRING, SUBSTR, ASCII, ORD,
                   // LOAD_FILE, VERSION, USER, DATABASE, CURRENT_USER, SYSTEM_USER
    KwSchema,      // INFORMATION_SCHEMA, PG_CATALOG, PG_SHADOW, SQLITE_MASTER, SYS, ALL_TABLES
  };

  struct Token {
    TokKind kind{TokKind::Eof};
    uint32_t offset{0};
    uint32_t length{0};
    bool after_comment{false};
  };

  struct TokenStream {
    std::array<Token, 256> tokens{};
    uint16_t count{0};
    uint32_t dialect_mask{kDialectAnsiSql};
    uint8_t evasion_depth{0};
    uint32_t lex_flags{kSqlAstNone};
    bool truncated{false};
  };

public:
  /**
   * Analyze a Web/API parameter value for SQL injection across host contexts.
   * Zero heap allocation.
   */
  [[nodiscard]] static SyntaxVerdict analyzeInjection(std::string_view raw,
                                                      const SyntaxConfig& cfg = {}) noexcept {
    SyntaxVerdict best;
    best.lang = SyntaxLang::Sql;
    if (raw.empty()) {
      return best;
    }

    const size_t max_bytes = cfg.max_input_bytes > 0 ? cfg.max_input_bytes : 8192;
    const std::string_view input = raw.size() > max_bytes ? raw.substr(0, max_bytes) : raw;

    // Ultra-fast benign pre-gate: if no SQL structural/operator byte and no keyword trigger, bail.
    if (!hasSqlTrigger(input)) {
      return best;
    }

    // Mode 1: Direct / unquoted numeric or identifier context.
    evaluateContext(input, 0, false, false, cfg, best);

    // Mode 2: Single-quoted host string breakout (supports multiple quotes / prior contractions).
    {
      std::array<size_t, 4> quotes{};
      const size_t qcount = findBreakoutQuotes(input, '\'', quotes);
      for (size_t qi = 0; qi < qcount; ++qi) {
        SyntaxVerdict v;
        v.lang = SyntaxLang::Sql;
        evaluateContext(input, quotes[qi] + 1, true, false, cfg, v);
        if (v.confidence > best.confidence ||
            (v.confidence == best.confidence && v.isBreakout() && !best.isBreakout())) {
          best = v;
          if (best.confidence >= 98 && best.isBreakout()) {
            break;
          }
        }
      }
    }

    // Mode 3: Double-quoted host string breakout (supports multiple quotes).
    {
      std::array<size_t, 4> quotes{};
      const size_t qcount = findBreakoutQuotes(input, '"', quotes);
      for (size_t qi = 0; qi < qcount; ++qi) {
        SyntaxVerdict v;
        v.lang = SyntaxLang::Sql;
        evaluateContext(input, quotes[qi] + 1, true, false, cfg, v);
        if (v.confidence > best.confidence ||
            (v.confidence == best.confidence && v.isBreakout() && !best.isBreakout())) {
          best = v;
          if (best.confidence >= 98 && best.isBreakout()) {
            break;
          }
        }
      }
    }

    // Mode 4: PostgreSQL dollar-quoted breakout ($$...$$ or $tag$...$tag$).
    {
      size_t tag_start = 0;
      const size_t dd_end = findDollarQuoteEnd(input, tag_start);
      if (dd_end != std::string_view::npos) {
        SyntaxVerdict v;
        v.lang = SyntaxLang::Sql;
        v.dialect_mask |= kDialectPostgres;
        evaluateContext(input, dd_end, true, true, cfg, v);
        if (v.confidence > best.confidence ||
            (v.confidence == best.confidence && v.isBreakout() && !best.isBreakout())) {
          best = v;
        }
      }
    }

    // Mode 5: Mid-word quote-comma-quote SQL keyword fragmentation (`' un","ion se","lect 1,2,3`,
    //         `" un','ion se','lect 1`). Only triggers when `<alpha>","<alpha>` or `<alpha>','<alpha>`
    //         splits an identifier (valid CSV `"a","b"` collapses `"a","b"` -> `"ab"`, never `UNION SELECT`).
    if (!best.isBreakout() && input.size() >= 12 && input.size() <= 512 &&
        (input.find("\",\"") != std::string_view::npos ||
         input.find("','") != std::string_view::npos)) {
      std::array<char, 512> defrag{};
      size_t dlen = 0;
      uint32_t splits = 0;
      for (size_t i = 0; i < input.size(); ++i) {
        if (i > 0 && i + 3 < input.size() && detail::isAsciiAlpha(input[i - 1]) &&
            (input[i] == '"' || input[i] == '\'') && input[i + 1] == ',' && input[i + 2] == input[i] &&
            detail::isAsciiAlpha(input[i + 3])) {
          ++splits;
          i += 2;
          continue;
        }
        defrag[dlen++] = input[i];
      }
      if (splits > 0 && dlen >= 8) {
        const std::string_view dsv(defrag.data(), dlen);
        SyntaxVerdict dv;
        dv.lang = SyntaxLang::Sql;
        evaluateContext(dsv, 0, false, false, cfg, dv);
        for (char qc : std::array<char, 2>{'\'', '"'}) {
          std::array<size_t, 4> quotes{};
          const size_t qcount = findBreakoutQuotes(dsv, qc, quotes);
          for (size_t qi = 0; qi < qcount; ++qi) {
            SyntaxVerdict qv;
            qv.lang = SyntaxLang::Sql;
            evaluateContext(dsv, quotes[qi] + 1, true, false, cfg, qv);
            if (qv.confidence > dv.confidence ||
                (qv.confidence == dv.confidence && qv.isBreakout() && !dv.isBreakout())) {
              dv = qv;
            }
          }
        }
        if (dv.isBreakout()) {
          dv.evasion_depth = static_cast<uint8_t>(std::min<uint32_t>(16u, dv.evasion_depth + 1u));
          const uint32_t cap = static_cast<uint32_t>(input.size());
          for (uint8_t ei = 0; ei < dv.evidence_count; ++ei) {
            if (dv.evidence[ei].offset >= cap) {
              dv.evidence[ei].offset = 0;
              dv.evidence[ei].length = std::min<uint32_t>(cap, 32u);
            } else if (dv.evidence[ei].offset + dv.evidence[ei].length > cap) {
              dv.evidence[ei].length = cap - dv.evidence[ei].offset;
            }
          }
          best = dv;
        }
      }
    }

    return best;
  }

  /**
   * Analyze a full SQL statement (for Stone Rhino DB Inline Proxy).
   * Distinguishes legitimate filtered queries from bulk exfiltration, schema dumps, file I/O,
   * privilege escalation, and stacked/tautology attacks.
   */
  [[nodiscard]] static SyntaxVerdict analyzeFullSql(std::string_view raw,
                                                    const SyntaxConfig& cfg = {}) noexcept {
    SyntaxVerdict verdict;
    verdict.lang = SyntaxLang::DbSql;
    if (raw.empty()) {
      return verdict;
    }

    const size_t max_bytes = cfg.max_input_bytes > 0 ? cfg.max_input_bytes : 8192;
    const std::string_view input = raw.size() > max_bytes ? raw.substr(0, max_bytes) : raw;
    TokenStream ts;
    tokenize(input, 0, cfg, ts);
    verdict.tokens_consumed = ts.count;
    verdict.dialect_mask = ts.dialect_mask;
    verdict.evasion_depth = ts.evasion_depth;
    verdict.budget_exhausted = ts.truncated;
    if (ts.lex_flags != kSqlAstNone) {
      verdict.ast_flags |= ts.lex_flags;
    }

    if (ts.count == 0) {
      return verdict;
    }

    bool has_select = false;
    bool has_select_star = false;
    bool has_from = false;
    bool has_where = false;
    bool has_limit = false;
    bool has_delete_or_update = false;
    bool has_union_select = false;
    bool post_union_has_from = false;
    bool post_union_has_where_or_limit = false;
    uint8_t statement_count = 1;
    uint8_t score = 0;

    for (uint16_t i = 0; i < ts.count; ++i) {
      const Token& tok = ts.tokens[i];
      const std::string_view lex = tokenText(input, tok);

      switch (tok.kind) {
      case TokKind::KwSelect:
        has_select = true;
        if (i + 1 < ts.count && ts.tokens[i + 1].kind == TokKind::OpArith &&
            tokenText(input, ts.tokens[i + 1]) == "*") {
          has_select_star = true;
        }
        break;
      case TokKind::KwFrom:
        has_from = true;
        if (has_union_select) {
          post_union_has_from = true;
        }
        break;
      case TokKind::KwWhere:
        has_where = true;
        if (has_union_select) {
          post_union_has_where_or_limit = true;
        }
        break;
      case TokKind::KwLimit:
      case TokKind::KwTop:
      case TokKind::KwFetch:
        has_limit = true;
        if (has_union_select) {
          post_union_has_where_or_limit = true;
        }
        break;
      case TokKind::KwDmlWrite:
        if (detail::iequals(lex, "delete") || detail::iequals(lex, "update")) {
          has_delete_or_update = true;
        }
        break;
      case TokKind::KwDdl:
        verdict.addFlag(kSqlAstDestructiveDdl, tok.offset, tok.length);
        score = std::max<uint8_t>(score, 85);
        break;
      case TokKind::KwSchema:
        verdict.addFlag(kSqlAstSchemaProbe, tok.offset, tok.length);
        score = std::max<uint8_t>(score, 88);
        break;
      case TokKind::KwOutfile:
      case TokKind::KwDumpfile:
        verdict.addFlag(kSqlAstFileIo, tok.offset, tok.length);
        score = std::max<uint8_t>(score, 95);
        break;
      case TokKind::KwFuncStr:
        if (detail::iequals(lex, "load_file")) {
          verdict.addFlag(kSqlAstFileIo, tok.offset, tok.length);
          score = std::max<uint8_t>(score, 95);
        }
        break;
      case TokKind::KwExec:
        if (detail::iequals(lex, "copy") && detail::icontains(input, "program")) {
          verdict.addFlag(kSqlAstFileIo, tok.offset, tok.length);
          score = std::max<uint8_t>(score, 95);
        } else if (detail::iequals(lex, "exec") || detail::iequals(lex, "execute")) {
          if (detail::icontains(input, "xp_cmdshell") || detail::icontains(input, "sp_oacreate")) {
            verdict.addFlag(kSqlAstFileIo, tok.offset, tok.length);
            score = std::max<uint8_t>(score, 98);
          }
        }
        break;
      case TokKind::KwUnion:
        if (i + 1 < ts.count && (ts.tokens[i + 1].kind == TokKind::KwSelect ||
                                 (i + 2 < ts.count &&
                                  (ts.tokens[i + 1].kind == TokKind::KwAll ||
                                   ts.tokens[i + 1].kind == TokKind::KwDistinct) &&
                                  ts.tokens[i + 2].kind == TokKind::KwSelect))) {
          has_union_select = true;
          post_union_has_from = false;
          post_union_has_where_or_limit = false;
        }
        break;
      case TokKind::Semicolon:
        if (i + 1 < ts.count && ts.tokens[i + 1].kind != TokKind::CommentEol) {
          ++statement_count;
        }
        break;
      default:
        break;
      }

      // Check for SQL tautology inside WHERE clause (e.g. WHERE user='a' OR 1=1).
      if (has_where && (tok.kind == TokKind::KwOr || tok.kind == TokKind::OpConcat)) {
        uint16_t pos = static_cast<uint16_t>(i + 1);
        if (parseBooleanTautology(input, ts, pos, 0, cfg.max_recursion_depth)) {
          verdict.addFlag(kSqlAstTautology, tok.offset, tok.length);
          score = std::max<uint8_t>(score, 92);
        }
      }
    }

    if (statement_count > 1) {
      verdict.addFlag(kSqlAstStackedQuery, 0, static_cast<uint32_t>(input.size()));
      score = std::max<uint8_t>(score, 85);
    }

    // Unbounded SELECT * FROM <table> without WHERE or LIMIT -> bulk exfiltration.
    if (has_select && has_select_star && has_from && !has_where && !has_limit) {
      verdict.addFlag(kSqlAstBulkExfil, 0, static_cast<uint32_t>(input.size()));
      score = std::max<uint8_t>(score, 80);
    }

    // DELETE / UPDATE without WHERE -> destructive bulk mutation.
    if (has_delete_or_update && !has_where) {
      verdict.addFlag(kSqlAstDestructiveDdl, 0, static_cast<uint32_t>(input.size()));
      score = std::max<uint8_t>(score, 85);
    }

    if (has_union_select &&
        ((verdict.ast_flags & (kSqlAstSchemaProbe | kSqlAstCommentEvasion)) ||
         (post_union_has_from && !post_union_has_where_or_limit))) {
      verdict.addFlag(kSqlAstUnionSelect, 0, static_cast<uint32_t>(input.size()));
      score = std::max<uint8_t>(score, 90);
    }

    verdict.confidence = score;
    if (score >= 75) {
      verdict.context = (verdict.ast_flags & kSqlAstBulkExfil) ? ExecutionContext::BulkDataExfil
                                                               : ExecutionContext::ConfirmedBreakout;
    } else if (score >= 40) {
      verdict.context = ExecutionContext::SuspiciousExpr;
    }
    return verdict;
  }

private:
  [[nodiscard]] static std::string_view tokenText(std::string_view input,
                                                  const Token& tok) noexcept {
    if (tok.offset >= input.size()) {
      return {};
    }
    const size_t len = std::min<size_t>(tok.length, input.size() - tok.offset);
    return input.substr(tok.offset, len);
  }

  [[nodiscard]] static bool hasSqlTrigger(std::string_view input) noexcept {
    bool has_space = false;
    for (size_t i = 0; i < input.size(); ++i) {
      const char c = input[i];
      switch (c) {
      case '\'':
      case '"':
      case '`':
      case ';':
      case '(':
      case ')':
      case '=':
      case '<':
      case '>':
      case '!':
      case '#':
      case '$':
      case '|':
      case '&':
      case '*':
      case '/':
      case '-':
        return true;
      case ' ':
      case '\t':
      case '\n':
      case '\r':
        has_space = true;
        break;
      default:
        break;
      }
    }
    if (!has_space || input.size() < 6) {
      return false;
    }
    // Check bare keyword attacks without punctuation (e.g. "1 union select 1", "from information_schema.")
    return detail::icontains(input, "union") || detail::icontains(input, "select") ||
           detail::icontains(input, "waitfor") || detail::icontains(input, "order by") ||
           detail::icontains(input, "having") || detail::icontains(input, "sleep") ||
           detail::icontains(input, "information_schema") || detail::icontains(input, "xp_cmdshell") ||
           detail::icontains(input, "exec ");
  }

  [[nodiscard]] static size_t findBreakoutQuotes(std::string_view input, char q,
                                                 std::array<size_t, 4>& out) noexcept {
    size_t count = 0;
    size_t first_quote = std::string_view::npos;
    size_t last_quote = std::string_view::npos;
    for (size_t i = 0; i < input.size(); ++i) {
      // Only skip backslash-escaped double quotes (JSON strings); in ANSI SQL / Postgres / SQLite /
      // Oracle / MSSQL, `\'` DOES close a single-quoted string literal!
      if (q == '"' && input[i] == '\\' && i + 1 < input.size()) {
        ++i;
        continue;
      }
      if (input[i] != q) {
        continue;
      }
      if (first_quote == std::string_view::npos) {
        first_quote = i;
      }
      last_quote = i;
      // Prioritize quotes followed by non-alpha (space/operator/comment/EOF), OR immediately
      // followed by a SQL breakout keyword without whitespace (e.g. `"or 1=1"`, `'and 1=1'`,
      // `'union select 1--`). Contractions like `O'Brien` / `it's` / `don't` are still skipped.
      bool plausible_breakout =
          (i + 1 >= input.size()) || !detail::isAsciiAlpha(input[i + 1]);
      if (!plausible_breakout) {
        size_t wend = i + 1;
        while (wend < input.size() && detail::isAsciiAlpha(input[wend]) && (wend - (i + 1)) <= 12) {
          ++wend;
        }
        const std::string_view kw = input.substr(i + 1, wend - (i + 1));
        const TokKind kk = classifyKeyword(kw);
        if (kk == TokKind::KwOr || kk == TokKind::KwAnd || kk == TokKind::KwXor ||
            kk == TokKind::KwUnion || kk == TokKind::KwSelect || kk == TokKind::KwWhere ||
            kk == TokKind::KwHaving || kk == TokKind::KwOrder || kk == TokKind::KwGroup ||
            kk == TokKind::KwLike || kk == TokKind::KwIs || kk == TokKind::KwIn ||
            kk == TokKind::KwBetween || kk == TokKind::KwCollate || kk == TokKind::KwNullCheck ||
            kk == TokKind::KwFuncTime || kk == TokKind::KwFuncErr || kk == TokKind::KwFuncSqlOnly) {
          plausible_breakout = true;
        }
      }
      if (plausible_breakout && count < out.size()) {
        out[count++] = i;
      }
    }
    if (count == 0 && first_quote != std::string_view::npos) {
      out[count++] = first_quote;
    }
    if (last_quote != std::string_view::npos) {
      bool seen = false;
      for (size_t k = 0; k < count; ++k) {
        if (out[k] == last_quote) {
          seen = true;
          break;
        }
      }
      if (!seen) {
        if (count < out.size()) {
          out[count++] = last_quote;
        } else {
          out[out.size() - 1] = last_quote;
        }
      }
    }
    return count;
  }

  [[nodiscard]] static size_t findDollarQuoteEnd(std::string_view input,
                                                 size_t& out_tag_start) noexcept {
    size_t pos = 0;
    while (pos < input.size()) {
      const size_t d = input.find('$', pos);
      if (d == std::string_view::npos) {
        return std::string_view::npos;
      }
      if (d + 1 < input.size() && input[d + 1] == '$') {
        out_tag_start = d;
        return d + 2;
      }
      // PostgreSQL tagged dollar quote: $[A-Za-z_][A-Za-z_0-9]{0,31}$
      if (d + 2 < input.size() &&
          (detail::isAsciiAlpha(input[d + 1]) || input[d + 1] == '_')) {
        size_t j = d + 2;
        const size_t lim = std::min(input.size(), d + 34);
        while (j < lim && (detail::isAsciiAlnum(input[j]) || input[j] == '_')) {
          ++j;
        }
        if (j < input.size() && input[j] == '$') {
          out_tag_start = d;
          return j + 1;
        }
      }
      pos = d + 1;
    }
    return std::string_view::npos;
  }

  [[nodiscard]] static TokKind classifyKeyword(std::string_view word) noexcept {
    switch (word.size()) {
    case 2:
      if (detail::iequals(word, "or")) return TokKind::KwOr;
      if (detail::iequals(word, "in")) return TokKind::KwIn;
      if (detail::iequals(word, "is")) return TokKind::KwIs;
      if (detail::iequals(word, "by")) return TokKind::KwBy;
      if (detail::iequals(word, "as")) return TokKind::KwAs;
      break;
    case 3:
      if (detail::iequals(word, "and")) return TokKind::KwAnd;
      if (detail::iequals(word, "xor")) return TokKind::KwXor;
      if (detail::iequals(word, "not")) return TokKind::KwNot;
      if (detail::iequals(word, "all")) return TokKind::KwAll;
      if (detail::iequals(word, "top")) return TokKind::KwTop;
      if (detail::iequals(word, "end")) return TokKind::KwEnd;
      if (detail::iequals(word, "chr")) return TokKind::KwFuncStr;
      if (detail::iequals(word, "ord")) return TokKind::KwFuncStr;
      if (detail::iequals(word, "exp")) return TokKind::KwFuncErr;
      if (detail::iequals(word, "sys")) return TokKind::KwSchema;
      break;
    case 4:
      if (detail::iequals(word, "from")) return TokKind::KwFrom;
      if (detail::iequals(word, "like")) return TokKind::KwLike;
      if (detail::iequals(word, "glob")) return TokKind::KwLike;
      if (detail::iequals(word, "null")) return TokKind::KwNull;
      if (detail::iequals(word, "true")) return TokKind::KwTrue;
      if (detail::iequals(word, "into")) return TokKind::KwInto;
      if (detail::iequals(word, "case")) return TokKind::KwCase;
      if (detail::iequals(word, "when")) return TokKind::KwWhen;
      if (detail::iequals(word, "then")) return TokKind::KwThen;
      if (detail::iequals(word, "else")) return TokKind::KwElse;
      if (detail::iequals(word, "drop")) return TokKind::KwDdl;
      if (detail::iequals(word, "exec")) return TokKind::KwExec;
      if (detail::iequals(word, "call")) return TokKind::KwExec;
      if (detail::iequals(word, "copy")) return TokKind::KwExec;
      if (detail::iequals(word, "char")) return TokKind::KwFuncStr;
      if (detail::iequals(word, "user")) return TokKind::KwFuncStr;
      if (detail::iequals(word, "cast")) return TokKind::KwFuncErr;
      break;
    case 5:
      if (detail::iequals(word, "union")) return TokKind::KwUnion;
      if (detail::iequals(word, "where")) return TokKind::KwWhere;
      if (detail::iequals(word, "false")) return TokKind::KwFalse;
      if (detail::iequals(word, "order")) return TokKind::KwOrder;
      if (detail::iequals(word, "group")) return TokKind::KwGroup;
      if (detail::iequals(word, "limit")) return TokKind::KwLimit;
      if (detail::iequals(word, "fetch")) return TokKind::KwFetch;
      if (detail::iequals(word, "alter")) return TokKind::KwDdl;
      if (detail::iequals(word, "grant")) return TokKind::KwDdl;
      if (detail::iequals(word, "sleep")) return TokKind::KwFuncTime;
      if (detail::iequals(word, "delay")) return TokKind::KwExec;
      if (detail::iequals(word, "ascii")) return TokKind::KwFuncStr;
      if (detail::iequals(word, "floor")) return TokKind::KwFuncErr;
      if (detail::iequals(word, "rlike")) return TokKind::KwLike;
      if (detail::iequals(word, "ilike")) return TokKind::KwLike;
      break;
    case 6:
      if (detail::iequals(word, "select")) return TokKind::KwSelect;
      if (detail::iequals(word, "exists")) return TokKind::KwExists;
      if (detail::iequals(word, "having")) return TokKind::KwHaving;
      if (detail::iequals(word, "offset")) return TokKind::KwOffset;
      if (detail::iequals(word, "insert")) return TokKind::KwDmlWrite;
      if (detail::iequals(word, "update")) return TokKind::KwDmlWrite;
      if (detail::iequals(word, "delete")) return TokKind::KwDmlWrite;
      if (detail::iequals(word, "create")) return TokKind::KwDdl;
      if (detail::iequals(word, "revoke")) return TokKind::KwDdl;
      if (detail::iequals(word, "concat")) return TokKind::KwFuncStr;
      if (detail::iequals(word, "substr")) return TokKind::KwFuncStr;
      if (detail::iequals(word, "regexp")) return TokKind::KwLike;
      if (detail::iequals(word, "isnull")) return TokKind::KwNullCheck;
      break;
    case 7:
      if (detail::iequals(word, "between")) return TokKind::KwBetween;
      if (detail::iequals(word, "outfile")) return TokKind::KwOutfile;
      if (detail::iequals(word, "execute")) return TokKind::KwExec;
      if (detail::iequals(word, "declare")) return TokKind::KwExec;
      if (detail::iequals(word, "waitfor")) return TokKind::KwExec;
      if (detail::iequals(word, "replace")) return TokKind::KwDmlWrite;
      if (detail::iequals(word, "convert")) return TokKind::KwFuncErr;
      if (detail::iequals(word, "version")) return TokKind::KwFuncStr;
      if (detail::iequals(word, "notnull")) return TokKind::KwNullCheck;
      if (detail::iequals(word, "collate")) return TokKind::KwCollate;
      if (detail::iequals(word, "db_name")) return TokKind::KwFuncSqlOnly;
      break;
    case 8:
      if (detail::iequals(word, "distinct")) return TokKind::KwDistinct;
      if (detail::iequals(word, "dumpfile")) return TokKind::KwDumpfile;
      if (detail::iequals(word, "truncate")) return TokKind::KwDdl;
      if (detail::iequals(word, "pg_sleep")) return TokKind::KwFuncTime;
      if (detail::iequals(word, "database")) return TokKind::KwFuncStr;
      if (detail::iequals(word, "pg_users")) return TokKind::KwSchema;
      if (detail::iequals(word, "unlikely")) return TokKind::KwFuncSqlOnly;
      if (detail::iequals(word, "make_set")) return TokKind::KwFuncSqlOnly;
      break;
    case 9:
      if (detail::iequals(word, "benchmark")) return TokKind::KwFuncTime;
      if (detail::iequals(word, "updatexml")) return TokKind::KwFuncErr;
      if (detail::iequals(word, "load_file")) return TokKind::KwFuncStr;
      if (detail::iequals(word, "substring")) return TokKind::KwFuncStr;
      if (detail::iequals(word, "concat_ws")) return TokKind::KwFuncStr;
      if (detail::iequals(word, "pg_shadow")) return TokKind::KwSchema;
      if (detail::iequals(word, "dbms_pipe")) return TokKind::KwFuncTime;
      if (detail::iequals(word, "dbms_lock")) return TokKind::KwFuncTime;
      break;
    case 10:
      if (detail::iequals(word, "pg_catalog")) return TokKind::KwSchema;
      if (detail::iequals(word, "all_tables")) return TokKind::KwSchema;
      if (detail::iequals(word, "randomblob")) return TokKind::KwFuncTime;
      if (detail::iequals(word, "likelihood")) return TokKind::KwFuncSqlOnly;
      if (detail::iequals(word, "json_valid")) return TokKind::KwFuncSqlOnly;
      break;
    case 11:
      if (detail::iequals(word, "distinctrow")) return TokKind::KwDistinct;
      if (detail::iequals(word, "gtid_subset")) return TokKind::KwFuncErr;
      if (detail::iequals(word, "system_user")) return TokKind::KwFuncStr;
      if (detail::iequals(word, "find_in_set")) return TokKind::KwFuncSqlOnly;
      if (detail::iequals(word, "suser_sname")) return TokKind::KwFuncSqlOnly;
      break;
    case 12:
      if (detail::iequals(word, "extractvalue")) return TokKind::KwFuncErr;
      if (detail::iequals(word, "group_concat")) return TokKind::KwFuncStr;
      if (detail::iequals(word, "current_user")) return TokKind::KwFuncStr;
      break;
    case 13:
      if (detail::iequals(word, "sqlite_master")) return TokKind::KwSchema;
      break;
    case 14:
      if (detail::iequals(word, "sqlite_version")) return TokKind::KwFuncSqlOnly;
      break;
    case 18:
      if (detail::iequals(word, "information_schema")) return TokKind::KwSchema;
      break;
    case 24:
      if (detail::iequals(word, "sqlite_compileoption_get")) return TokKind::KwFuncSqlOnly;
      break;
    case 25:
      if (detail::iequals(word, "sqlite_compileoption_used")) return TokKind::KwFuncSqlOnly;
      break;
    default:
      break;
    }
    return TokKind::Ident;
  }

  static void tokenize(std::string_view input, size_t start_pos, const SyntaxConfig& cfg,
                       TokenStream& out) noexcept {
    const uint16_t cap = std::min<uint16_t>(cfg.max_tokens, static_cast<uint16_t>(out.tokens.size()));
    size_t i = start_pos;
    const size_t n = input.size();
    bool saw_inline_comment = false;

    auto push = [&](TokKind k, size_t off, size_t len) -> bool {
      if (out.count >= cap) {
        out.truncated = true;
        return false;
      }
      out.tokens[out.count++] =
          Token{k, static_cast<uint32_t>(off), static_cast<uint32_t>(len), saw_inline_comment};
      saw_inline_comment = false;
      return true;
    };

    while (i < n) {
      const char c = input[i];
      if (detail::isAsciiSpace(c)) {
        ++i;
        continue;
      }

      // Block comment /* ... */ or MySQL versioned executable comment /*!50000 ... */
      if (c == '/' && i + 1 < n && input[i + 1] == '*') {
        if (i + 2 < n && input[i + 2] == '!') {
          // MySQL conditional execution comment: unwrap the inner SQL tokens!
          out.dialect_mask |= kDialectMySql;
          out.lex_flags |= kSqlAstVersionedComment | kSqlAstCommentEvasion;
          if (out.evasion_depth < 16) ++out.evasion_depth;
          i += 3;
          while (i < n && detail::isAsciiDigit(input[i])) {
            ++i;
          }
          saw_inline_comment = true;
          continue;
        }
        // Standard inline comment: skip until */
        const size_t close = input.find("*/", i + 2);
        out.lex_flags |= kSqlAstCommentEvasion;
        if (out.evasion_depth < 16) ++out.evasion_depth;
        saw_inline_comment = true;
        if (close == std::string_view::npos) {
          break;
        }
        i = close + 2;
        continue;
      }

      // Skip stray closing */ from unwrapped /*!50000 ... */
      if (c == '*' && i + 1 < n && input[i + 1] == '/') {
        i += 2;
        continue;
      }

      // Line comment: -- (followed by space, +, -, tab, or EOF) or #
      // Advance ONLY to end-of-line ('\n') so multiline SQLi (`1 -- ok\nUNION SELECT...`) is parsed!
      if (c == '-' && i + 1 < n && input[i + 1] == '-') {
        if (i + 2 == n || detail::isAsciiSpace(input[i + 2]) || input[i + 2] == '+' ||
            input[i + 2] == '-') {
          const size_t nl = input.find('\n', i + 2);
          const size_t end = (nl == std::string_view::npos) ? n : (nl + 1);
          if (!push(TokKind::CommentEol, i, end - i)) {
            return;
          }
          i = end;
          if (i >= n) {
            break;
          }
          continue;
        }
      }
      if (c == '#') {
        out.dialect_mask |= kDialectMySql;
        const size_t nl = input.find('\n', i + 1);
        const size_t end = (nl == std::string_view::npos) ? n : (nl + 1);
        if (!push(TokKind::CommentEol, i, end - i)) {
          return;
        }
        i = end;
        if (i >= n) {
          break;
        }
        continue;
      }

      // Single or double quoted string literal
      if (c == '\'' || c == '"') {
        const size_t start = i;
        ++i;
        while (i < n) {
          if (input[i] == '\\' && i + 1 < n) {
            i += 2;
            continue;
          }
          if (input[i] == c) {
            if (i + 1 < n && input[i + 1] == c) {
              i += 2; // SQL doubled quote escape
              continue;
            }
            ++i;
            break;
          }
          ++i;
        }
        if (!push(c == '\'' ? TokKind::StringSingle : TokKind::StringDouble, start, i - start)) {
          return;
        }
        continue;
      }

      // PostgreSQL dollar-quoted string $$...$$ or $tag$...$tag$
      if (c == '$') {
        size_t tag_end = i + 1;
        while (tag_end < n && (detail::isAsciiAlnum(input[tag_end]) || input[tag_end] == '_')) {
          ++tag_end;
        }
        if (tag_end < n && input[tag_end] == '$') {
          out.dialect_mask |= kDialectPostgres;
          out.lex_flags |= kSqlAstDollarQuote;
          const std::string_view tag = input.substr(i, tag_end - i + 1);
          const size_t close = input.find(tag, tag_end + 1);
          const size_t end = (close == std::string_view::npos) ? n : close + tag.size();
          if (!push(TokKind::StringDollar, i, end - i)) {
            return;
          }
          i = end;
          continue;
        }
      }

      // Backtick identifier (MySQL) or [bracket] identifier (MSSQL, only when not an array-key
      // expression containing `;`, `(`, `)`, `'`, `"`, or `\n` such as `name[0;select sleep(8);#]`)
      if (c == '`') {
        out.dialect_mask |= kDialectMySql;
        const size_t start = i++;
        while (i < n && input[i] != '`') {
          ++i;
        }
        if (i < n) ++i;
        const std::string_view inner =
            (i > start + 2) ? input.substr(start + 1, i - start - 2) : std::string_view{};
        if (!push(classifyKeyword(inner), start, i - start)) {
          return;
        }
        continue;
      }
      if (c == '[') {
        size_t j = i + 1;
        bool valid_ident_bracket = true;
        while (j < n && input[j] != ']') {
          const char bc = input[j];
          if ((j - i) > 64 || bc == ';' || bc == '(' || bc == ')' || bc == '\'' || bc == '"' ||
              bc == '\n' || bc == '\r' || bc == '#') {
            valid_ident_bracket = false;
            break;
          }
          ++j;
        }
        if (valid_ident_bracket && j < n && input[j] == ']') {
          out.dialect_mask |= kDialectMsSql;
          const std::string_view inner =
              (j > i + 1) ? input.substr(i + 1, j - i - 1) : std::string_view{};
          if (!push(classifyKeyword(inner), i, (j + 1) - i)) {
            return;
          }
          i = j + 1;
          continue;
        }
        ++i;
        continue;
      }

      // Hex literal 0x...
      if (c == '0' && i + 2 < n && (input[i + 1] == 'x' || input[i + 1] == 'X') &&
          detail::isAsciiHex(input[i + 2])) {
        const size_t start = i;
        i += 2;
        while (i < n && detail::isAsciiHex(input[i])) {
          ++i;
        }
        out.dialect_mask |= kDialectMsSql | kDialectMySql;
        out.lex_flags |= kSqlAstHexOrCharObfuscation;
        if (!push(TokKind::HexLiteral, start, i - start)) {
          return;
        }
        continue;
      }

      // Numeric literal
      if (detail::isAsciiDigit(c)) {
        const size_t start = i++;
        while (i < n && (detail::isAsciiDigit(input[i]) || input[i] == '.')) {
          ++i;
        }
        if (!push(TokKind::Number, start, i - start)) {
          return;
        }
        continue;
      }

      // Identifier or SQL keyword (including @@global_var)
      if (detail::isAsciiAlpha(c) || c == '_' || c == '@') {
        const size_t start = i++;
        while (i < n &&
               (detail::isAsciiAlnum(input[i]) || input[i] == '_' || input[i] == '@' ||
                input[i] == '$')) {
          ++i;
        }
        const std::string_view word = input.substr(start, i - start);
        if (!push(classifyKeyword(word), start, i - start)) {
          return;
        }
        continue;
      }

      // Multi-char operators
      if (c == '<' && i + 2 < n && input[i + 1] == '=' && input[i + 2] == '>') {
        if (!push(TokKind::OpCompare, i, 3)) return;
        i += 3;
        continue;
      }
      if ((c == '!' && i + 1 < n && input[i + 1] == '=') ||
          (c == '<' && i + 1 < n && (input[i + 1] == '>' || input[i + 1] == '=')) ||
          (c == '>' && i + 1 < n && input[i + 1] == '=')) {
        if (!push(TokKind::OpCompare, i, 2)) return;
        i += 2;
        continue;
      }
      if (c == '|' && i + 1 < n && input[i + 1] == '|') {
        out.dialect_mask |= kDialectOracle | kDialectPostgres;
        if (!push(TokKind::OpConcat, i, 2)) return;
        i += 2;
        continue;
      }
      if (c == '&' && i + 1 < n && input[i + 1] == '&') {
        out.dialect_mask |= kDialectMySql;
        if (!push(TokKind::OpLogicalAnd, i, 2)) return;
        i += 2;
        continue;
      }
      if (c == ':' && i + 1 < n && input[i + 1] == ':') {
        out.dialect_mask |= kDialectPostgres;
        if (!push(TokKind::OpTypeCast, i, 2)) return;
        i += 2;
        continue;
      }

      // Single-char operators & punctuation
      switch (c) {
      case '=':
      case '<':
      case '>':
        if (!push(TokKind::OpCompare, i, 1)) return;
        break;
      case '+':
      case '-':
      case '*':
      case '/':
      case '%':
      case '^':
      case '~':
        if (!push(TokKind::OpArith, i, 1)) return;
        break;
      case '&':
      case '|':
        if (!push(TokKind::OpBitwise, i, 1)) return;
        break;
      case '(':
        if (!push(TokKind::LParen, i, 1)) return;
        break;
      case ')':
        if (!push(TokKind::RParen, i, 1)) return;
        break;
      case ',':
        if (!push(TokKind::Comma, i, 1)) return;
        break;
      case ';':
        if (!push(TokKind::Semicolon, i, 1)) return;
        break;
      case '.':
        if (!push(TokKind::Dot, i, 1)) return;
        break;
      default:
        break;
      }
      ++i;
    }
  }

  [[nodiscard]] static bool isLiteral(TokKind k) noexcept {
    return k == TokKind::Number || k == TokKind::HexLiteral || k == TokKind::StringSingle ||
           k == TokKind::StringDouble || k == TokKind::StringDollar || k == TokKind::KwTrue ||
           k == TokKind::KwFalse || k == TokKind::KwNull;
  }

  [[nodiscard]] static bool isPrimaryExpr(TokKind k) noexcept {
    return isLiteral(k) || k == TokKind::Ident || k == TokKind::KwFuncStr ||
           k == TokKind::KwFuncTime || k == TokKind::KwFuncErr || k == TokKind::KwFuncSqlOnly;
  }

  [[nodiscard]] static bool isPgCastType(std::string_view t) noexcept {
    return detail::iequals(t, "int") || detail::iequals(t, "int4") ||
           detail::iequals(t, "int8") || detail::iequals(t, "integer") ||
           detail::iequals(t, "bigint") || detail::iequals(t, "smallint") ||
           detail::iequals(t, "numeric") || detail::iequals(t, "text") ||
           detail::iequals(t, "varchar") || detail::iequals(t, "json") ||
           detail::iequals(t, "jsonb") || detail::iequals(t, "regclass") ||
           detail::iequals(t, "bool") || detail::iequals(t, "boolean") ||
           detail::iequals(t, "xml");
  }

  /**
   * Bounded recursive-descent parser for a SQL boolean tautology or executable predicate
   * immediately following OR / AND / || / && / XOR / HAVING.
   * Examples accepted:
   *   1=1, 'a'='a', 2>1, 1!=2, (1)=(1), NOT 0, TRUE, 1 LIKE 1, 1 IN (1),
   *   EXISTS(SELECT 1), SLEEP(5), PG_SLEEP(5), (SELECT 1)=1, ASCII(SUBSTR(...))>64,
   *   email NOTNULL, email ILIKE email, id GLOB 1, unlikely(id), json_valid(id)
   * Examples rejected:
   *   "update your profile", "the best option", "something else"
   */
  [[nodiscard]] static bool parseBooleanTautology(std::string_view input, const TokenStream& ts,
                                                  uint16_t& pos, uint8_t depth,
                                                  uint8_t max_depth,
                                                  bool allow_ident_cmp = true,
                                                  bool quote_broken = false,
                                                  bool has_sql_terminator = false) noexcept {
    if (pos >= ts.count || depth >= max_depth) {
      return false;
    }

    // Strip leading unary NOT / ! / ~ / - / +
    bool negated = false;
    while (pos < ts.count &&
           (ts.tokens[pos].kind == TokKind::KwNot || ts.tokens[pos].kind == TokKind::OpArith)) {
      if (ts.tokens[pos].kind == TokKind::KwNot) negated = !negated;
      ++pos;
    }
    if (pos >= ts.count) {
      return false;
    }

    // Unwrap grouping parentheses: ((1=1)) or (SELECT ...)
    if (ts.tokens[pos].kind == TokKind::LParen) {
      uint16_t inner = static_cast<uint16_t>(pos + 1);
      if (inner < ts.count && ts.tokens[inner].kind == TokKind::KwSelect) {
        return true; // Subquery predicate: OR (SELECT ...)
      }
      if (parseBooleanTautology(input, ts, inner, static_cast<uint8_t>(depth + 1), max_depth,
                                allow_ident_cmp, quote_broken, has_sql_terminator)) {
        pos = inner;
        return true;
      }
      // Fall through to check `(1)=(1)` where left side is a parenthesized literal.
    }

    const Token& lhs = ts.tokens[pos];

    // Direct boolean constant: OR TRUE / OR NOT FALSE / OR NOT 0
    // Reject English adjective+noun pairs like "having true friends" or "not false alarm"
    // where TRUE/FALSE is immediately followed by an arbitrary identifier.
    if (lhs.kind == TokKind::KwTrue) {
      if (pos + 1 < ts.count && ts.tokens[pos + 1].kind == TokKind::Ident) {
        return false;
      }
      ++pos;
      return true;
    }
    if (negated && (lhs.kind == TokKind::KwFalse ||
                    (lhs.kind == TokKind::Number && tokenText(input, lhs) == "0"))) {
      if (lhs.kind == TokKind::KwFalse && pos + 1 < ts.count &&
          ts.tokens[pos + 1].kind == TokKind::Ident) {
        return false;
      }
      ++pos;
      return true;
    }

    // EXISTS (SELECT ...)
    if (lhs.kind == TokKind::KwExists && pos + 2 < ts.count &&
        ts.tokens[pos + 1].kind == TokKind::LParen &&
        ts.tokens[pos + 2].kind == TokKind::KwSelect) {
      return true;
    }

    // Time-blind / error-based / SQL-only function call: SLEEP(5), PG_SLEEP(5), BENCHMARK(...),
    // EXTRACTVALUE(...), UPDATEXML(...), LIKELIHOOD(...), UNLIKELY(...), JSON_VALID(...),
    // SQLITE_COMPILEOPTION_USED(...), SQLITE_COMPILEOPTION_GET(...)
    if ((lhs.kind == TokKind::KwFuncTime || lhs.kind == TokKind::KwFuncErr ||
         lhs.kind == TokKind::KwFuncSqlOnly) &&
        pos + 1 < ts.count && ts.tokens[pos + 1].kind == TokKind::LParen) {
      return true;
    }

    // SQLite `GLOB(id, id)` or `GLOB 1` inside quote-broken context (`'or glob(id,id);`, `'or(glob 1)--`)
    if (lhs.kind == TokKind::KwLike && detail::iequals(tokenText(input, lhs), "glob") &&
        quote_broken && pos + 1 < ts.count &&
        (ts.tokens[pos + 1].kind == TokKind::LParen || isLiteral(ts.tokens[pos + 1].kind))) {
      return true;
    }

    // Quote-broken + terminator (`--`, `#`, `;`) + SQLite/SQL boolean function (`' or json(id);`,
    // `' or likely(id)--`, `' or unicode(id)--`)
    if (quote_broken && has_sql_terminator && lhs.kind == TokKind::Ident && pos + 1 < ts.count &&
        ts.tokens[pos + 1].kind == TokKind::LParen) {
      const std::string_view fn = tokenText(input, lhs);
      if (detail::iequals(fn, "json") || detail::iequals(fn, "likely") ||
          detail::iequals(fn, "typeof") || detail::iequals(fn, "unicode") ||
          detail::iequals(fn, "changes") || detail::iequals(fn, "ifnull") ||
          detail::iequals(fn, "nullif")) {
        return true;
      }
    }

    // Consume LHS atom (possibly parenthesized literal or function call)
    uint16_t cur = pos;
    bool lhs_is_const = false;
    bool lhs_is_func = false;
    if (ts.tokens[cur].kind == TokKind::LParen && cur + 2 < ts.count &&
        isPrimaryExpr(ts.tokens[cur + 1].kind) && ts.tokens[cur + 2].kind == TokKind::RParen) {
      lhs_is_const = isLiteral(ts.tokens[cur + 1].kind);
      cur = static_cast<uint16_t>(cur + 3);
    } else if (isPrimaryExpr(ts.tokens[cur].kind)) {
      lhs_is_const = isLiteral(ts.tokens[cur].kind);
      if (cur + 1 < ts.count && ts.tokens[cur + 1].kind == TokKind::LParen) {
        lhs_is_func = (ts.tokens[cur].kind == TokKind::KwFuncStr ||
                       ts.tokens[cur].kind == TokKind::KwFuncTime ||
                       ts.tokens[cur].kind == TokKind::KwFuncErr ||
                       ts.tokens[cur].kind == TokKind::KwFuncSqlOnly);
        // Skip balanced parens up to 32 tokens
        uint16_t pdepth = 0;
        uint16_t scan = static_cast<uint16_t>(cur + 1);
        while (scan < ts.count && scan < cur + 32) {
          if (ts.tokens[scan].kind == TokKind::LParen) ++pdepth;
          else if (ts.tokens[scan].kind == TokKind::RParen) {
            if (pdepth > 0) --pdepth;
            if (pdepth == 0) {
              ++scan;
              break;
            }
          }
          ++scan;
        }
        cur = scan;
      } else {
        ++cur;
      }
    } else {
      return false;
    }

    // Optional simple arithmetic on LHS: e.g. 1+1 = 2
    if (cur + 1 < ts.count && ts.tokens[cur].kind == TokKind::OpArith &&
        isPrimaryExpr(ts.tokens[cur + 1].kind)) {
      cur = static_cast<uint16_t>(cur + 2);
    }

    if (cur >= ts.count) {
      return false;
    }

    // SQLite postfix null check: `<col> NOTNULL` / `<col> ISNULL`
    if (ts.tokens[cur].kind == TokKind::KwNullCheck) {
      return true;
    }

    // Optional `NOT` before `LIKE` / `ILIKE` / `RLIKE` / `REGEXP` / `GLOB` / `IN` / `BETWEEN`
    if (ts.tokens[cur].kind == TokKind::KwNot && cur + 1 < ts.count &&
        (ts.tokens[cur + 1].kind == TokKind::KwLike || ts.tokens[cur + 1].kind == TokKind::KwIn ||
         ts.tokens[cur + 1].kind == TokKind::KwBetween)) {
      ++cur;
    }

    // Comparison operator: =, !=, <>, <=>, <, >, <=, >=, LIKE/ILIKE/RLIKE/REGEXP/GLOB, IS [NOT],
    // IN (...), BETWEEN
    const TokKind op = ts.tokens[cur].kind;
    if (op == TokKind::OpCompare || op == TokKind::KwLike) {
      uint16_t rhs = static_cast<uint16_t>(cur + 1);
      if (rhs < ts.count && ts.tokens[rhs].kind == TokKind::OpArith) ++rhs;
      if (rhs < ts.count && ts.tokens[rhs].kind == TokKind::LParen) {
        if (rhs + 1 < ts.count && ts.tokens[rhs + 1].kind == TokKind::KwSelect) {
          return true; // LHS = (SELECT ...)
        }
        if (rhs + 2 < ts.count && isPrimaryExpr(ts.tokens[rhs + 1].kind) &&
            ts.tokens[rhs + 2].kind == TokKind::RParen) {
          rhs = static_cast<uint16_t>(rhs + 1);
        }
      }
      if (rhs < ts.count) {
        if (lhs_is_const || lhs_is_func) {
          return true;
        }
        // Plain identifier compared against a literal (e.g. `y > 20` vs `' OR user='admin'`):
        // require SQL breakout / clause / comment / leading numeric context so English/math prose
        // like "if x < 10 and y > 20" is not falsely flagged as SQL tautology.
        if (allow_ident_cmp && isLiteral(ts.tokens[rhs].kind)) {
          return true;
        }
        // Quote-broken identifier-vs-identifier SQL comparison (`' and email ilike email--`,
        // `' and password glob password;`, `' or username like totpSecret escape 'x';`)
        if (quote_broken && ts.tokens[rhs].kind == TokKind::Ident) {
          if (op == TokKind::KwLike) {
            const std::string_view op_txt = tokenText(input, ts.tokens[cur]);
            const bool is_non_english_like = !detail::iequals(op_txt, "like");
            const bool has_escape_kw =
                (rhs + 1 < ts.count && detail::iequals(tokenText(input, ts.tokens[rhs + 1]), "escape"));
            const bool self_cmp =
                detail::iequals(tokenText(input, lhs), tokenText(input, ts.tokens[rhs]));
            if (is_non_english_like || has_sql_terminator || has_escape_kw || self_cmp) {
              return true;
            }
          } else if (has_sql_terminator &&
                     detail::iequals(tokenText(input, lhs), tokenText(input, ts.tokens[rhs]))) {
            return true;
          }
        }
      }
    } else if (op == TokKind::KwIs) {
      uint16_t rhs = static_cast<uint16_t>(cur + 1);
      if (rhs < ts.count && ts.tokens[rhs].kind == TokKind::KwNot) ++rhs;
      if (rhs < ts.count &&
          (ts.tokens[rhs].kind == TokKind::KwNull || ts.tokens[rhs].kind == TokKind::KwTrue ||
           ts.tokens[rhs].kind == TokKind::KwFalse ||
           ((lhs_is_const || quote_broken) &&
            (isLiteral(ts.tokens[rhs].kind) || ts.tokens[rhs].kind == TokKind::KwFuncSqlOnly)))) {
        return true;
      }
    } else if (op == TokKind::KwIn && cur + 2 < ts.count &&
               ts.tokens[cur + 1].kind == TokKind::LParen &&
               (isLiteral(ts.tokens[cur + 2].kind) || ts.tokens[cur + 2].kind == TokKind::KwSelect)) {
      return true;
    } else if (op == TokKind::KwBetween && cur + 3 < ts.count &&
               isLiteral(ts.tokens[cur + 1].kind) && ts.tokens[cur + 2].kind == TokKind::KwAnd &&
               isLiteral(ts.tokens[cur + 3].kind)) {
      return true;
    }

    return false;
  }

  [[nodiscard]] static bool isValidStackedSqlStatement(std::string_view input,
                                                       const TokenStream& ts,
                                                       uint16_t kw_idx) noexcept {
    if (kw_idx >= ts.count) return false;
    const TokKind nk = ts.tokens[kw_idx].kind;
    const std::string_view kw = tokenText(input, ts.tokens[kw_idx]);
    if (nk == TokKind::KwSelect) {
      return kw_idx + 1 < ts.count;
    }
    if (nk == TokKind::KwDmlWrite) {
      if (kw_idx + 1 >= ts.count) return false;
      const Token& t1 = ts.tokens[kw_idx + 1];
      const std::string_view w1 = tokenText(input, t1);
      if (detail::iequals(kw, "insert") || detail::iequals(kw, "replace") ||
          detail::iequals(kw, "merge")) {
        return t1.kind == TokKind::KwInto || t1.kind == TokKind::KwOr ||
               detail::iequals(w1, "ignore") || detail::iequals(w1, "low_priority") ||
               detail::iequals(w1, "delayed") ||
               (t1.kind == TokKind::Ident && kw_idx + 2 < ts.count &&
                (ts.tokens[kw_idx + 2].kind == TokKind::LParen ||
                 detail::iequals(tokenText(input, ts.tokens[kw_idx + 2]), "values") ||
                 detail::iequals(tokenText(input, ts.tokens[kw_idx + 2]), "set") ||
                 ts.tokens[kw_idx + 2].kind == TokKind::KwSelect));
      }
      if (detail::iequals(kw, "delete")) {
        return t1.kind == TokKind::KwFrom || detail::iequals(w1, "quick") ||
               detail::iequals(w1, "ignore") || detail::iequals(w1, "low_priority") ||
               (t1.kind == TokKind::Ident && kw_idx + 2 < ts.count &&
                ts.tokens[kw_idx + 2].kind == TokKind::KwFrom);
      }
      if (detail::iequals(kw, "update")) {
        for (uint16_t k = static_cast<uint16_t>(kw_idx + 2);
             k < ts.count && k <= kw_idx + 5; ++k) {
          if (detail::iequals(tokenText(input, ts.tokens[k]), "set")) return true;
        }
        return false;
      }
      return false;
    }
    if (nk == TokKind::KwDdl) {
      if (kw_idx + 1 >= ts.count) return false;
      const std::string_view w1 = tokenText(input, ts.tokens[kw_idx + 1]);
      return detail::iequals(w1, "table") || detail::iequals(w1, "database") ||
             detail::iequals(w1, "schema") || detail::iequals(w1, "view") ||
             detail::iequals(w1, "index") || detail::iequals(w1, "user") ||
             detail::iequals(w1, "role") || detail::iequals(w1, "function") ||
             detail::iequals(w1, "procedure") || detail::iequals(w1, "trigger") ||
             detail::iequals(w1, "sequence") || detail::iequals(w1, "type") ||
             detail::iequals(w1, "event") || detail::iequals(w1, "temporary") ||
             detail::iequals(w1, "temp") || detail::iequals(w1, "unique") ||
             detail::iequals(w1, "or") || detail::iequals(w1, "if") ||
             detail::iequals(w1, "all") || detail::iequals(w1, "select") ||
             detail::iequals(w1, "usage") || detail::iequals(w1, "execute");
    }
    if (nk == TokKind::KwExec) {
      if (kw_idx + 1 >= ts.count) return false;
      const Token& t1 = ts.tokens[kw_idx + 1];
      const std::string_view w1 = tokenText(input, t1);
      if (detail::iequals(kw, "waitfor")) {
        return detail::iequals(w1, "delay") || detail::iequals(w1, "time");
      }
      if (detail::iequals(kw, "delay")) {
        return false; // Not a standalone SQL statement keyword
      }
      if (detail::iequals(kw, "call")) {
        // SQL `CALL proc(...)` or `CALL schema.proc(...)` requires `(`
        if (t1.kind != TokKind::Ident && t1.kind != TokKind::KwFuncTime &&
            t1.kind != TokKind::KwFuncStr && t1.kind != TokKind::KwSchema) {
          return false;
        }
        if (kw_idx + 2 < ts.count && ts.tokens[kw_idx + 2].kind == TokKind::LParen) return true;
        if (kw_idx + 4 < ts.count && ts.tokens[kw_idx + 2].kind == TokKind::Dot &&
            ts.tokens[kw_idx + 4].kind == TokKind::LParen) {
          return true;
        }
        return false;
      }
      if (detail::iequals(kw, "declare")) {
        if (!w1.empty() && w1[0] == '@') return true;
        if (t1.kind == TokKind::Ident && kw_idx + 2 < ts.count) {
          const std::string_view w2 = tokenText(input, ts.tokens[kw_idx + 2]);
          return detail::iequals(w2, "cursor") || detail::iequals(w2, "int") ||
                 detail::iequals(w2, "integer") || detail::iequals(w2, "varchar") ||
                 detail::iequals(w2, "nvarchar") || detail::iequals(w2, "char") ||
                 detail::iequals(w2, "text") || detail::iequals(w2, "sysname");
        }
        return false;
      }
      if (detail::iequals(kw, "copy")) {
        for (uint16_t k = static_cast<uint16_t>(kw_idx + 2);
             k < ts.count && k <= kw_idx + 6; ++k) {
          if (ts.tokens[k].kind == TokKind::KwFrom ||
              detail::iequals(tokenText(input, ts.tokens[k]), "to")) {
            return true;
          }
        }
        return false;
      }
      if (detail::iequals(kw, "exec") || detail::iequals(kw, "execute")) {
        if (t1.kind == TokKind::LParen || t1.kind == TokKind::StringSingle ||
            t1.kind == TokKind::StringDouble || t1.kind == TokKind::HexLiteral) {
          return true;
        }
        if (!w1.empty() && (w1[0] == '@' || detail::istartsWith(w1, "xp_") ||
                            detail::istartsWith(w1, "sp_") || detail::iequals(w1, "master") ||
                            detail::iequals(w1, "msdb") || detail::iequals(w1, "sys"))) {
          return true;
        }
        if (t1.kind == TokKind::Ident) {
          if (kw_idx + 2 >= ts.count) return true;
          const Token& t2 = ts.tokens[kw_idx + 2];
          const std::string_view w2 = tokenText(input, t2);
          return t2.kind == TokKind::Semicolon || t2.kind == TokKind::CommentEol ||
                 t2.kind == TokKind::LParen || t2.kind == TokKind::Dot ||
                 t2.kind == TokKind::StringSingle || t2.kind == TokKind::StringDouble ||
                 t2.kind == TokKind::Number || t2.kind == TokKind::HexLiteral ||
                 (!w2.empty() && w2[0] == '@');
        }
      }
    }
    return false;
  }

  static void evaluateContext(std::string_view input, size_t start_pos, bool quote_broken,
                              bool dollar_quoted, const SyntaxConfig& cfg,
                              SyntaxVerdict& verdict) noexcept {
    // Reject Python/Shell/C/JS `if`/`elif`/`while` lines using `==` with balanced quotes
    // (`if os.name == 'posix' and ...:`, `elif [[ "-h" == "$1" || ... ]]; then`).
    if (quote_broken && !dollar_quoted && start_pos > 0) {
      const char qc = input[start_pos - 1];
      size_t ls = start_pos - 1;
      while (ls > 0 && input[ls - 1] != '\n' && input[ls - 1] != '\r') --ls;
      size_t le = start_pos;
      while (le < input.size() && input[le] != '\n' && input[le] != '\r') ++le;
      size_t ind = ls;
      while (ind < le && (input[ind] == ' ' || input[ind] == '\t')) ++ind;
      const std::string_view line_trim = input.substr(ind, le - ind);
      if ((detail::istartsWith(line_trim, "if ") || detail::istartsWith(line_trim, "if(") ||
           detail::istartsWith(line_trim, "elif ") || detail::istartsWith(line_trim, "while ")) &&
          line_trim.find("==") != std::string_view::npos) {
        uint32_t qcount = 0;
        for (size_t k = ls; k < le; ++k) {
          if (input[k] == '\\' && k + 1 < le) {
            ++k;
            continue;
          }
          if (input[k] == qc) ++qcount;
        }
        if ((qcount & 1u) == 0u) {
          return;
        }
      }
    }

    TokenStream ts;
    tokenize(input, start_pos, cfg, ts);
    verdict.tokens_consumed = std::max(verdict.tokens_consumed, ts.count);
    verdict.dialect_mask |= ts.dialect_mask;
    verdict.evasion_depth = std::max(verdict.evasion_depth, ts.evasion_depth);
    verdict.budget_exhausted |= ts.truncated;
    if (ts.lex_flags != kSqlAstNone) {
      verdict.ast_flags |= ts.lex_flags;
    }

    if (ts.count == 0) {
      return;
    }

    uint16_t idx = 0;
    // If quote was broken, allow optional closing parentheses like `') OR 1=1--`
    if (quote_broken) {
      while (idx < ts.count && ts.tokens[idx].kind == TokKind::RParen) {
        ++idx;
      }
    } else {
      // Unquoted context: allow optional leading numeric/ident prefix e.g. `1 OR 1=1`, `id) UNION`
      if (idx < ts.count &&
          (ts.tokens[idx].kind == TokKind::Number || ts.tokens[idx].kind == TokKind::Ident ||
           ts.tokens[idx].kind == TokKind::HexLiteral)) {
        ++idx;
        while (idx < ts.count && ts.tokens[idx].kind == TokKind::RParen) {
          ++idx;
        }
      }
    }

    uint8_t score = 0;
    bool confirmed_ast = false;
    bool has_eol_comment = false;
    bool has_semicolon = false;
    bool has_sql_clause_kw = false;

    for (uint16_t i = 0; i < ts.count; ++i) {
      const TokKind k = ts.tokens[i].kind;
      if (k == TokKind::CommentEol) {
        has_eol_comment = true;
      } else if (k == TokKind::Semicolon) {
        has_semicolon = true;
      } else if (k == TokKind::KwSelect || k == TokKind::KwUnion || k == TokKind::KwFrom ||
                 k == TokKind::KwWhere || k == TokKind::KwGroup || k == TokKind::KwHaving ||
                 k == TokKind::KwDdl || k == TokKind::KwDmlWrite || k == TokKind::KwExec ||
                 k == TokKind::KwAs) {
        has_sql_clause_kw = true;
      }
    }
    const bool has_sql_terminator = has_eol_comment || has_semicolon;

    // Scan from idx (and also scan subsequent clauses for chained payloads).
    for (uint16_t i = idx; i < ts.count; ++i) {
      const Token& tok = ts.tokens[i];
      // For quote-broken context, require the FIRST structural token right at idx (no arbitrary
      // leading English words like `O'Brien and 1=1` unless it is a SQL procedural/conditional
      // construct like `'+if(benchmark(...))` or `') procedure analyse(...)`).
      if (quote_broken && i == idx) {
        if (tok.kind == TokKind::Ident) {
          const std::string_view w = tokenText(input, tok);
          const bool is_sql_proc_start =
              ((detail::iequals(w, "if") || detail::iequals(w, "iif") ||
                detail::iequals(w, "elt")) &&
               i + 1 < ts.count && ts.tokens[i + 1].kind == TokKind::LParen) ||
              (detail::iequals(w, "procedure") && i + 2 < ts.count &&
               detail::iequals(tokenText(input, ts.tokens[i + 1]), "analyse") &&
               ts.tokens[i + 2].kind == TokKind::LParen);
          if (!is_sql_proc_start) {
            // Immediately after `'` is an arbitrary identifier (e.g. "O'Brien", "it's", "don't")
            // NOT a SQL clause/operator -> abort this quote-breakout hypothesis!
            return;
          }
        }
      }

      // 1. UNION [ALL|DISTINCT] SELECT
      if (tok.kind == TokKind::KwUnion) {
        uint16_t next = static_cast<uint16_t>(i + 1);
        if (next < ts.count &&
            (ts.tokens[next].kind == TokKind::KwAll ||
             ts.tokens[next].kind == TokKind::KwDistinct)) {
          ++next;
        }
        if (next < ts.count && ts.tokens[next].kind == TokKind::KwSelect) {
          verdict.addFlag(kSqlAstUnionSelect, tok.offset, tok.length);
          score = std::max<uint8_t>(score, quote_broken ? 95 : 90);
          confirmed_ast = true;
        }
      }

      // 1b. Direct SELECT SQLi in web params (strict structural forms that never match prose,
      //     rejecting host-code string literals `cur.execute("SELECT * FROM ...")` where `"`
      //     immediately follows `(`):
      if (tok.kind == TokKind::KwSelect &&
          !(quote_broken && i == idx && start_pos >= 2 && input[start_pos - 2] == '(')) {
        if (i + 3 < ts.count && ts.tokens[i + 1].kind == TokKind::OpArith &&
            tokenText(input, ts.tokens[i + 1]) == "*" &&
            ts.tokens[i + 2].kind == TokKind::KwFrom &&
            (ts.tokens[i + 3].kind == TokKind::Ident ||
             ts.tokens[i + 3].kind == TokKind::KwSchema ||
             ts.tokens[i + 3].kind == TokKind::KwFuncStr)) {
          verdict.addFlag(kSqlAstUnionSelect, tok.offset, tok.length);
          score = std::max<uint8_t>(score, 88);
          confirmed_ast = true;
        } else if (i + 2 < ts.count) {
          uint16_t fn_idx = static_cast<uint16_t>(i + 1);
          if (ts.tokens[fn_idx].kind == TokKind::LParen && fn_idx + 1 < ts.count) {
            ++fn_idx;
          }
          const TokKind fk = ts.tokens[fn_idx].kind;
          const bool is_sel_fn =
              (fk == TokKind::KwFuncStr || fk == TokKind::KwFuncTime || fk == TokKind::KwFuncErr ||
               fk == TokKind::KwFuncSqlOnly ||
               (fk == TokKind::Ident && detail::iequals(tokenText(input, ts.tokens[fn_idx]), "if")));
          if (is_sel_fn && fn_idx + 1 < ts.count && ts.tokens[fn_idx + 1].kind == TokKind::LParen) {
            verdict.addFlag(kSqlAstSubquery, tok.offset, tok.length);
            score = std::max<uint8_t>(score, 86);
            confirmed_ast = true;
          } else if (ts.tokens[i + 1].kind == TokKind::Number &&
                     ts.tokens[i + 2].kind == TokKind::Comma) {
            // `SELECT 1, 2, 3, user(` (comma-separated numeric projection list)
            verdict.addFlag(kSqlAstUnionSelect, tok.offset, tok.length);
            score = std::max<uint8_t>(score, 86);
            confirmed_ast = true;
          }
        }
      }

      // 2. Boolean tautology / predicate after OR / AND / XOR / || / && / WHERE (constant tautology)
      if (tok.kind == TokKind::KwOr || tok.kind == TokKind::KwAnd ||
          tok.kind == TokKind::KwXor || tok.kind == TokKind::OpConcat ||
          tok.kind == TokKind::OpLogicalAnd ||
          (tok.kind == TokKind::KwWhere &&
           (quote_broken || has_eol_comment || has_semicolon))) {
        uint16_t pos = static_cast<uint16_t>(i + 1);
        const bool allow_ident_cmp =
            (tok.kind != TokKind::KwWhere) &&
            (quote_broken || has_eol_comment || has_sql_clause_kw || ts.evasion_depth > 0 ||
             (i <= idx && (idx == 0 || ts.tokens[0].kind == TokKind::Number ||
                           ts.tokens[0].kind == TokKind::HexLiteral)));
        if (parseBooleanTautology(input, ts, pos, 0, cfg.max_recursion_depth, allow_ident_cmp,
                                  quote_broken, has_sql_terminator)) {
          verdict.addFlag(kSqlAstTautology, tok.offset, tok.length);
          uint8_t s = quote_broken ? 90 : 80;
          if (has_eol_comment || ts.evasion_depth > 0) s = std::min<uint8_t>(100, s + 8);
          score = std::max(score, s);
          confirmed_ast = true;
        }
      }

      // 2b. High-precision direct SQL comparison/expression without leading OR/AND:
      //     - MySQL NULL-safe `<=>` between two literals (`42<=>42`)
      //     - `<literal> [NOT] (REGEXP|RLIKE|ILIKE|GLOB) (<literal>|IF(...))`
      //     - `<number> LIKE <number>` (`42 like 42`)
      //     - `<number> IS [NOT] <number>` (`1 is not 2`)
      if (tok.kind == TokKind::OpCompare && tok.length == 3 &&
          tokenText(input, tok) == "<=>" && i > 0 && i + 1 < ts.count &&
          isLiteral(ts.tokens[i - 1].kind) && isLiteral(ts.tokens[i + 1].kind)) {
        verdict.dialect_mask |= kDialectMySql;
        verdict.addFlag(kSqlAstTautology, tok.offset, tok.length);
        score = std::max<uint8_t>(score, 84);
        confirmed_ast = true;
      }
      if (tok.kind == TokKind::KwLike && (i > 0 || quote_broken) && i + 1 < ts.count) {
        const bool is_non_english_like = !detail::iequals(tokenText(input, tok), "like");
        const bool rhs_is_if_call =
            (ts.tokens[i + 1].kind == TokKind::Ident &&
             detail::iequals(tokenText(input, ts.tokens[i + 1]), "if") && i + 2 < ts.count &&
             ts.tokens[i + 2].kind == TokKind::LParen);
        bool lhs_literal = false;
        bool lhs_num = false;
        if (i > 0) {
          const uint16_t lhs_i = (i >= 2 && ts.tokens[i - 1].kind == TokKind::KwNot)
                                     ? static_cast<uint16_t>(i - 2)
                                     : static_cast<uint16_t>(i - 1);
          lhs_literal = isLiteral(ts.tokens[lhs_i].kind);
          lhs_num = (ts.tokens[lhs_i].kind == TokKind::Number);
        }
        if ((is_non_english_like && (lhs_literal || quote_broken) &&
             (isLiteral(ts.tokens[i + 1].kind) || rhs_is_if_call)) ||
            (lhs_num && ts.tokens[i + 1].kind == TokKind::Number)) {
          verdict.addFlag(kSqlAstTautology, tok.offset, tok.length);
          score = std::max<uint8_t>(score, 84);
          confirmed_ast = true;
        }
      }
      if (tok.kind == TokKind::KwIs && i > 0 && i + 1 < ts.count &&
          (ts.tokens[i - 1].kind == TokKind::Number || quote_broken)) {
        uint16_t rhs = static_cast<uint16_t>(i + 1);
        if (rhs < ts.count && ts.tokens[rhs].kind == TokKind::KwNot) ++rhs;
        if (rhs < ts.count &&
            (ts.tokens[rhs].kind == TokKind::Number ||
             ts.tokens[rhs].kind == TokKind::KwFuncSqlOnly)) {
          verdict.addFlag(kSqlAstTautology, tok.offset, tok.length);
          score = std::max<uint8_t>(score, quote_broken ? 88 : 82);
          confirmed_ast = true;
        }
      }

      // 2c. Quote-broken SQLite/MySQL `COLLATE <collation>` (`user'collate nocase--`),
      //     `' notnull --`, or `'glob 1;`
      if (quote_broken && i == idx) {
        if (tok.kind == TokKind::KwCollate && i + 1 < ts.count &&
            (ts.tokens[i + 1].kind == TokKind::Ident ||
             ts.tokens[i + 1].kind == TokKind::StringSingle ||
             ts.tokens[i + 1].kind == TokKind::StringDouble)) {
          verdict.addFlag(kSqlAstQuoteBreakout, tok.offset, tok.length);
          score = std::max<uint8_t>(score, 86);
          confirmed_ast = true;
        } else if (tok.kind == TokKind::KwNullCheck && has_sql_terminator) {
          verdict.addFlag(kSqlAstTautology, tok.offset, tok.length);
          score = std::max<uint8_t>(score, 84);
          confirmed_ast = true;
        } else if (tok.kind == TokKind::KwLike && detail::iequals(tokenText(input, tok), "glob") &&
                   i + 1 < ts.count && isLiteral(ts.tokens[i + 1].kind)) {
          verdict.addFlag(kSqlAstTautology, tok.offset, tok.length);
          score = std::max<uint8_t>(score, 84);
          confirmed_ast = true;
        }
      }

      // 3. Stacked query: `; <SELECT|DDL|DML|EXEC>` (validated against SQL statement grammar so
      //    English prose `; call when you get here` / `; exec will create` never FPs!)
      if (tok.kind == TokKind::Semicolon && i + 1 < ts.count) {
        const TokKind nk = ts.tokens[i + 1].kind;
        if ((nk == TokKind::KwSelect || nk == TokKind::KwDdl || nk == TokKind::KwDmlWrite ||
             nk == TokKind::KwExec) &&
            isValidStackedSqlStatement(input, ts, static_cast<uint16_t>(i + 1))) {
          verdict.addFlag(kSqlAstStackedQuery, tok.offset, tok.length);
          score = std::max<uint8_t>(score, quote_broken ? 95 : 88);
          confirmed_ast = true;
        } else if (nk == TokKind::Ident && detail::iequals(tokenText(input, ts.tokens[i + 1]), "shutdown") &&
                   (quote_broken || has_eol_comment || i + 2 == ts.count ||
                    ts.tokens[i + 2].kind == TokKind::Semicolon)) {
          verdict.addFlag(kSqlAstStackedQuery, tok.offset, tok.length);
          score = std::max<uint8_t>(score, quote_broken ? 94 : 86);
          confirmed_ast = true;
        } else if (nk == TokKind::Ident && i + 2 < ts.count &&
                   ts.tokens[i + 2].kind == TokKind::LParen) {
          const std::string_view fn = tokenText(input, ts.tokens[i + 1]);
          if (detail::iequals(fn, "if")) {
            // Scan past balanced `(...)` and check for trailing SQL statement keyword
            uint16_t pdepth = 0;
            uint16_t scan = static_cast<uint16_t>(i + 2);
            while (scan < ts.count && scan < i + 24) {
              if (ts.tokens[scan].kind == TokKind::LParen) ++pdepth;
              else if (ts.tokens[scan].kind == TokKind::RParen && --pdepth == 0) {
                ++scan;
                break;
              }
              ++scan;
            }
            if (pdepth == 0 && scan < ts.count) {
              const TokKind tk = ts.tokens[scan].kind;
              if (tk == TokKind::KwSelect || tk == TokKind::KwDdl || tk == TokKind::KwDmlWrite ||
                  tk == TokKind::KwExec) {
                verdict.addFlag(kSqlAstStackedQuery, tok.offset, tok.length);
                score = std::max<uint8_t>(score, quote_broken ? 95 : 88);
                confirmed_ast = true;
              }
            }
          } else if (detail::iequals(fn, "iif")) {
            uint16_t pos = static_cast<uint16_t>(i + 3);
            if (parseBooleanTautology(input, ts, pos, 0, cfg.max_recursion_depth, false,
                                      quote_broken, has_sql_terminator)) {
              verdict.addFlag(kSqlAstStackedQuery, tok.offset, tok.length);
              score = std::max<uint8_t>(score, quote_broken ? 92 : 86);
              confirmed_ast = true;
            }
          }
        }
      }

      // 3b. Conditional SQL functions `ELT(<tautology>, ...)` / `IIF(<tautology>, ...)`
      //     and MySQL `PROCEDURE ANALYSE(...)`
      const bool has_logical_prev =
          (i > 0 && (ts.tokens[i - 1].kind == TokKind::KwAnd ||
                     ts.tokens[i - 1].kind == TokKind::KwOr ||
                     ts.tokens[i - 1].kind == TokKind::OpLogicalAnd ||
                     ts.tokens[i - 1].kind == TokKind::KwSelect ||
                     ts.tokens[i - 1].kind == TokKind::KwExec));
      if (tok.kind == TokKind::Ident && i + 1 < ts.count) {
        const std::string_view fn = tokenText(input, tok);
        if ((detail::iequals(fn, "elt") || detail::iequals(fn, "iif")) &&
            ts.tokens[i + 1].kind == TokKind::LParen &&
            (quote_broken || has_eol_comment || has_sql_clause_kw || has_semicolon ||
             has_logical_prev)) {
          uint16_t pos = static_cast<uint16_t>(i + 2);
          if (parseBooleanTautology(input, ts, pos, 0, cfg.max_recursion_depth, false,
                                    quote_broken, has_sql_terminator)) {
            verdict.addFlag(kSqlAstErrorBased, tok.offset, tok.length);
            score = std::max<uint8_t>(score, quote_broken ? 92 : 86);
            confirmed_ast = true;
          }
        } else if (detail::iequals(fn, "procedure") && i + 2 < ts.count &&
                   detail::iequals(tokenText(input, ts.tokens[i + 1]), "analyse") &&
                   ts.tokens[i + 2].kind == TokKind::LParen) {
          verdict.dialect_mask |= kDialectMySql;
          verdict.addFlag(kSqlAstErrorBased, tok.offset, tok.length);
          score = std::max<uint8_t>(score, 92);
          confirmed_ast = true;
        }
      }
      // 3c. SQL `CASE WHEN <cond> THEN ... END` boolean/error-based blind expression
      if (tok.kind == TokKind::KwCase && i + 3 < ts.count &&
          ts.tokens[i + 1].kind == TokKind::KwWhen &&
          (quote_broken || has_eol_comment || has_sql_clause_kw || has_semicolon ||
           has_logical_prev)) {
        uint16_t cond_pos = static_cast<uint16_t>(i + 2);
        const bool cond_taut = parseBooleanTautology(input, ts, cond_pos, 0,
                                                     cfg.max_recursion_depth, false, quote_broken,
                                                     has_sql_terminator);
        bool has_then = false;
        bool has_end = false;
        const uint16_t scan_lim = static_cast<uint16_t>(std::min<uint32_t>(ts.count, i + 40u));
        for (uint16_t s = static_cast<uint16_t>(i + 2); s < scan_lim; ++s) {
          if (ts.tokens[s].kind == TokKind::KwThen) has_then = true;
          else if (has_then && ts.tokens[s].kind == TokKind::KwEnd) {
            has_end = true;
            break;
          }
        }
        if (has_then && has_end && (cond_taut || has_logical_prev || has_semicolon)) {
          verdict.addFlag(kSqlAstTautology, tok.offset, tok.length);
          score = std::max<uint8_t>(score, quote_broken ? 92 : 86);
          confirmed_ast = true;
        }
      }

      // 4. Time-blind / Error-based / SQL-only functions
      // Generic math/type functions (floor, exp, cast, convert) require SQL context and must not
      // be method calls like `math.floor(3.7)` or `convert(usd, eur)` in benign code/text.
      if ((tok.kind == TokKind::KwFuncTime || tok.kind == TokKind::KwFuncErr ||
           tok.kind == TokKind::KwFuncSqlOnly) &&
          i + 1 < ts.count && ts.tokens[i + 1].kind == TokKind::LParen) {
        bool valid_func = true;
        if (tok.kind == TokKind::KwFuncErr) {
          const std::string_view fname = tokenText(input, tok);
          const bool is_generic_fn = detail::iequals(fname, "floor") ||
                                     detail::iequals(fname, "exp") ||
                                     detail::iequals(fname, "cast") ||
                                     detail::iequals(fname, "convert");
          if (is_generic_fn) {
            const bool is_method_call = (i > 0 && ts.tokens[i - 1].kind == TokKind::Dot);
            const bool has_logical_prefix =
                (i > 0 && (ts.tokens[i - 1].kind == TokKind::KwAnd ||
                           ts.tokens[i - 1].kind == TokKind::KwOr ||
                           ts.tokens[i - 1].kind == TokKind::OpLogicalAnd ||
                           ts.tokens[i - 1].kind == TokKind::OpConcat));
            valid_func = !is_method_call &&
                         (quote_broken || has_eol_comment || has_sql_clause_kw ||
                          has_logical_prefix || confirmed_ast);
          }
        }
        if (valid_func) {
          verdict.addFlag(tok.kind == TokKind::KwFuncTime ? kSqlAstTimeBlind : kSqlAstErrorBased,
                          tok.offset, tok.length);
          score = std::max<uint8_t>(score, quote_broken ? 94 : 86);
          confirmed_ast = true;
        }
      }

      // 4b. PostgreSQL cast error-based SQLi: `func(...)::int` / `...)::jsonb`
      //     (In C++, `)::int` is syntactically invalid, guaranteeing 0 FP on C++ code!)
      if (tok.kind == TokKind::OpTypeCast && i > 0 && i + 1 < ts.count &&
          ts.tokens[i - 1].kind == TokKind::RParen &&
          isPgCastType(tokenText(input, ts.tokens[i + 1]))) {
        verdict.dialect_mask |= kDialectPostgres;
        verdict.addFlag(kSqlAstErrorBased, tok.offset, tok.length);
        score = std::max<uint8_t>(score, 88);
        confirmed_ast = true;
      }

      // 5. WAITFOR DELAY '...' & EXEC xp_cmdshell / master..xp_cmdshell / sp_oacreate
      if (tok.kind == TokKind::KwExec) {
        const std::string_view ex = tokenText(input, tok);
        if (detail::iequals(ex, "waitfor") && i + 1 < ts.count &&
            detail::iequals(tokenText(input, ts.tokens[i + 1]), "delay")) {
          verdict.dialect_mask |= kDialectMsSql;
          verdict.addFlag(kSqlAstTimeBlind, tok.offset, tok.length);
          score = std::max<uint8_t>(score, 95);
          confirmed_ast = true;
        } else if ((detail::iequals(ex, "exec") || detail::iequals(ex, "execute")) &&
                   i + 1 < ts.count) {
          const std::string_view tail = input.substr(ts.tokens[i + 1].offset);
          if (detail::icontains(tail, "xp_cmdshell") || detail::icontains(tail, "sp_oacreate") ||
              detail::icontains(tail, "sp_executesql") || detail::istartsWith(tail, "master.")) {
            verdict.dialect_mask |= kDialectMsSql;
            verdict.addFlag(kSqlAstFileIo, tok.offset, tok.length);
            score = std::max<uint8_t>(score, 95);
            confirmed_ast = true;
          }
        }
      }

      // 6. Subquery `(SELECT ... FROM ...)` or `(SELECT ...)`
      if (tok.kind == TokKind::LParen && i + 1 < ts.count &&
          ts.tokens[i + 1].kind == TokKind::KwSelect) {
        verdict.addFlag(kSqlAstSubquery, tok.offset, tok.length);
        score = std::max<uint8_t>(score, quote_broken ? 90 : 82);
        confirmed_ast = true;
      }

      // 7. ORDER BY <number> / GROUP BY <number> / HAVING <tautology>
      if ((tok.kind == TokKind::KwOrder || tok.kind == TokKind::KwGroup) && i + 2 < ts.count &&
          ts.tokens[i + 1].kind == TokKind::KwBy && ts.tokens[i + 2].kind == TokKind::Number) {
        if (quote_broken || has_eol_comment || ts.evasion_depth > 0) {
          verdict.addFlag(kSqlAstOrderGroupHaving, tok.offset, tok.length);
          score = std::max<uint8_t>(score, quote_broken ? 86 : 75);
          confirmed_ast = true;
        }
      }
      if (tok.kind == TokKind::KwHaving) {
        uint16_t pos = static_cast<uint16_t>(i + 1);
        const bool is_sql_agg =
            pos + 1 < ts.count && ts.tokens[pos].kind == TokKind::Ident &&
            ts.tokens[pos + 1].kind == TokKind::LParen &&
            (detail::iequals(tokenText(input, ts.tokens[pos]), "count") ||
             detail::iequals(tokenText(input, ts.tokens[pos]), "sum") ||
             detail::iequals(tokenText(input, ts.tokens[pos]), "avg") ||
             detail::iequals(tokenText(input, ts.tokens[pos]), "min") ||
             detail::iequals(tokenText(input, ts.tokens[pos]), "max"));
        const bool allow_having_ident =
            quote_broken || has_eol_comment || ts.evasion_depth > 0 || is_sql_agg ||
            (i > 0 && ts.tokens[0].kind == TokKind::Number);
        if (parseBooleanTautology(input, ts, pos, 0, cfg.max_recursion_depth, allow_having_ident,
                                  quote_broken, has_sql_terminator)) {
          verdict.addFlag(kSqlAstOrderGroupHaving, tok.offset, tok.length);
          score = std::max<uint8_t>(score, 88);
          confirmed_ast = true;
        }
      }

      // 8. Schema metadata & File I/O
      if (tok.kind == TokKind::KwSchema) {
        bool valid_schema = true;
        const bool has_schema_dot = (i + 1 < ts.count && ts.tokens[i + 1].kind == TokKind::Dot);
        const bool after_from = (i > 0 && ts.tokens[i - 1].kind == TokKind::KwFrom);
        if (tok.length == 3 && detail::iequals(tokenText(input, tok), "sys")) {
          // Bare `sys` is common in Python (`import sys; sys.path`, `sys.version`, `sys.argv`);
          // when followed by `.`, require a known SQL catalog table suffix so `sys.path`/`sys.version`
          // NEVER false-positive even alongside Python `from ...` or quotes!
          bool sql_sys_table = false;
          if (i + 2 < ts.count && ts.tokens[i + 1].kind == TokKind::Dot) {
            const std::string_view tbl = tokenText(input, ts.tokens[i + 2]);
            sql_sys_table = detail::iequals(tbl, "tables") || detail::iequals(tbl, "objects") ||
                            detail::iequals(tbl, "columns") || detail::iequals(tbl, "databases") ||
                            detail::iequals(tbl, "users") || detail::iequals(tbl, "all_tables") ||
                            detail::iequals(tbl, "tab") || detail::iequals(tbl, "x$schema") ||
                            detail::iequals(tbl, "user_tables") || detail::iequals(tbl, "dba_users");
          }
          valid_schema =
              has_schema_dot ? sql_sys_table : (confirmed_ast || (quote_broken && after_from));
        }
        if (valid_schema) {
          verdict.addFlag(kSqlAstSchemaProbe, tok.offset, tok.length);
          const bool strong_schema =
              quote_broken || has_eol_comment || after_from ||
              (has_schema_dot && tok.length > 3);
          score = std::max<uint8_t>(score, (quote_broken || confirmed_ast) ? 92
                                           : strong_schema                 ? 88
                                                                           : 76);
          if (strong_schema) confirmed_ast = true;
        }
      }
      if (tok.kind == TokKind::KwOutfile || tok.kind == TokKind::KwDumpfile ||
          (tok.kind == TokKind::KwFuncStr && detail::iequals(tokenText(input, tok), "load_file"))) {
        verdict.addFlag(kSqlAstFileIo, tok.offset, tok.length);
        score = std::max<uint8_t>(score, 94);
        confirmed_ast = true;
      }
    }

    // Special case: quote breakout immediately followed ONLY by optional `;` + SQL EOL comment
    // (`admin'--`, `admin'#`, `admin';--`, `admin';#`)
    if (quote_broken && !confirmed_ast && idx < ts.count) {
      uint16_t cidx = idx;
      bool had_semi = false;
      if (ts.tokens[cidx].kind == TokKind::Semicolon && cidx + 1 < ts.count) {
        had_semi = true;
        ++cidx;
      }
      if (ts.tokens[cidx].kind == TokKind::CommentEol) {
        const Token& ctok = ts.tokens[cidx];
        const char qchar = (start_pos > 0) ? input[start_pos - 1] : '\'';
        const bool is_hash = (ctok.offset < input.size() && input[ctok.offset] == '#');
        // Reject when comment starts on a NEW line (Python `#`, C `#include`, Markdown `##`)
        const std::string_view between =
            (ctok.offset >= start_pos) ? input.substr(start_pos, ctok.offset - start_pos)
                                       : std::string_view{};
        bool reject_comment = (between.find('\n') != std::string_view::npos ||
                               between.find('\r') != std::string_view::npos);
        const std::string_view ctext = tokenText(input, ctok);
        // Reject paired string literal beginning with `#` or `--` (`"#ffffff"`, `"#2 MOM"`, `echo "----"`)
        if (!reject_comment && !had_semi && ctok.offset == start_pos &&
            ctext.find(qchar) != std::string_view::npos) {
          reject_comment = true;
        }
        if (!reject_comment && is_hash && !had_semi) {
          // Count unescaped `qchar` on the current line up to `start_pos`: EVEN count (`home = '.' #`,
          // `OPTIMIZE '10' #`, `color_map["blu"]="..." #`) means all quotes on the line are balanced!
          if (start_pos >= 2) {
            size_t ls = start_pos - 1;
            while (ls > 0 && input[ls - 1] != '\n' && input[ls - 1] != '\r') --ls;
            uint32_t qcount = 0;
            for (size_t k = ls; k < start_pos; ++k) {
              if (input[k] == '\\' && k + 1 < start_pos) {
                ++k;
                continue;
              }
              if (input[k] == qchar) ++qcount;
            }
            if ((qcount & 1u) == 0u) {
              reject_comment = true;
            }
            // Space immediately preceding `'#` (`SOAP 1 '#`) opens a token rather than closing `admin'#`
            const char before_q = input[start_pos - 2];
            if (detail::isAsciiSpace(before_q) && ctok.offset == start_pos) {
              reject_comment = true;
            }
            if (qchar == '"' && (detail::isAsciiDigit(before_q) || before_q == '=' || before_q == ':')) {
              reject_comment = true;
            }
          }
        }
        // For double-quote `"` + `--` without `;` inside a JSON object (`{"notes":"... \"...\" -- ..."}`),
        // reject English em-dash prose when non-whitespace text + closing `"` follow `--` on the line.
        if (!reject_comment && !is_hash && qchar == '"' && !had_semi && input.size() >= 2 &&
            input.front() == '{' && input.back() == '}') {
          if (ctext.size() > 3) {
            size_t p = 2;
            while (p < ctext.size() && detail::isAsciiSpace(ctext[p])) ++p;
            if (p < ctext.size() && detail::isAsciiAlpha(ctext[p]) &&
                ctext.find('"', p) != std::string_view::npos) {
              reject_comment = true;
            }
          }
        }
        if (!reject_comment) {
          verdict.addFlag(kSqlAstQuoteBreakout, static_cast<uint32_t>(start_pos), 1);
          score = std::max<uint8_t>(score, 78);
          confirmed_ast = true;
        }
      }
    }

    if (quote_broken && confirmed_ast) {
      verdict.addFlag(kSqlAstQuoteBreakout, static_cast<uint32_t>(start_pos > 0 ? start_pos - 1 : 0),
                      1);
    }
    if (dollar_quoted && confirmed_ast) {
      verdict.addFlag(kSqlAstDollarQuote, static_cast<uint32_t>(start_pos), 2);
    }
    if (confirmed_ast && ts.evasion_depth > 0) {
      score = std::min<uint8_t>(100, static_cast<uint8_t>(score + std::min<uint8_t>(10, ts.evasion_depth * 3)));
    }

    verdict.confidence = score;
    if (confirmed_ast && score >= 70) {
      verdict.context = ExecutionContext::ConfirmedBreakout;
    } else if (score >= 40) {
      verdict.context = ExecutionContext::SuspiciousExpr;
    }
  }
};

} // namespace Syntax
} // namespace Common
} // namespace Wge
