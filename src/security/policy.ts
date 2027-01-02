import { createHash, randomBytes } from 'node:crypto';
import {
  existsSync,
  mkdirSync,
  readFileSync,
  realpathSync,
  renameSync,
  unlinkSync,
  writeFileSync,
} from 'node:fs';
import { homedir } from 'node:os';
import * as path from 'node:path';
import type {
  ArgRegexRule,
  McpToolAnnotations,
  McpToolDefinition,
  PolicyConfig,
  PolicyEvaluation,
} from '../types.js';

type GlobToken =
  | { kind: 'literal'; code: number }
  | { kind: 'qmark' }
  | { kind: 'star' }
  | { kind: 'globstar' }
  | { kind: 'globstar_slash' };

function tokenizeGlob(pattern: string): GlobToken[] {
  const tokens: GlobToken[] = [];
  let i = 0;
  while (i < pattern.length) {
    const ch = pattern[i];
    if (ch === '*') {
      let stars = 0;
      while (i < pattern.length && pattern[i] === '*') {
        stars++;
        i++;
      }
      if (stars >= 2) {
        if (i < pattern.length && pattern[i] === '/') {
          i++;
          const prev = tokens[tokens.length - 1];
          if (!prev || prev.kind !== 'globstar_slash') {
            tokens.push({ kind: 'globstar_slash' });
          }
        } else {
          const prev = tokens[tokens.length - 1];
          if (!prev || prev.kind !== 'globstar') {
            tokens.push({ kind: 'globstar' });
          }
        }
      } else {
        tokens.push({ kind: 'star' });
      }
    } else if (ch === '?') {
      tokens.push({ kind: 'qmark' });
      i++;
    } else {
      tokens.push({ kind: 'literal', code: pattern.charCodeAt(i) });
      i++;
    }
  }
  return tokens;
}

const SLASH_CODE = '/'.charCodeAt(0);

/**
 * Polynomial-time O(n * m) glob matcher supporting `*`, `?`, and `**`.
 * Immune to ReDoS (no dynamic regex compilation or backtracking).
 *
 * When `pathMode === false` (default for tool names, arg paths, hosts), `*` and `?`
 * also match `/` so slash-namespaced tools like `github/delete_repo` match `*delete_repo*`
 * and `*`. Pass `pathMode = true` ONLY for filesystem path matching.
 */
export function matchesPattern(
  value: string,
  pattern: string,
  caseInsensitive = false,
  pathMode = false,
): boolean {
  let v = pathMode ? value.replace(/\\/g, '/') : value;
  let p = pathMode ? pattern.replace(/\\/g, '/') : pattern;

  if (caseInsensitive) {
    v = v.toLowerCase();
    p = p.toLowerCase();
  }

  const tokens = tokenizeGlob(p);
  const n = v.length;
  let prev = new Uint8Array(n + 1);
  let next = new Uint8Array(n + 1);
  prev[0] = 1;

  for (const tok of tokens) {
    next.fill(0);
    switch (tok.kind) {
      case 'literal': {
        for (let j = 1; j <= n; j++) {
          if (prev[j - 1] === 1 && v.charCodeAt(j - 1) === tok.code) {
            next[j] = 1;
          }
        }
        break;
      }
      case 'qmark': {
        for (let j = 1; j <= n; j++) {
          if (prev[j - 1] === 1 && (!pathMode || v.charCodeAt(j - 1) !== SLASH_CODE)) {
            next[j] = 1;
          }
        }
        break;
      }
      case 'star': {
        for (let j = 0; j <= n; j++) {
          if (prev[j] === 1) {
            next[j] = 1;
          } else if (
            j > 0 &&
            next[j - 1] === 1 &&
            (!pathMode || v.charCodeAt(j - 1) !== SLASH_CODE)
          ) {
            next[j] = 1;
          }
        }
        break;
      }
      case 'globstar': {
        let seenPrev = false;
        for (let j = 0; j <= n; j++) {
          if (prev[j] === 1) {
            seenPrev = true;
          }
          if (seenPrev) {
            next[j] = 1;
          }
        }
        break;
      }
      case 'globstar_slash': {
        // Matches zero directory segments OR any non-empty prefix ending with `/`
        let seenPrev = false;
        for (let j = 0; j <= n; j++) {
          if (j > 0 && seenPrev && v.charCodeAt(j - 1) === SLASH_CODE) {
            next[j] = 1;
          }
          if (prev[j] === 1) {
            next[j] = 1;
            seenPrev = true;
          }
        }
        break;
      }
    }
    const tmp = prev;
    prev = next;
    next = tmp;
  }

  return prev[n] === 1;
}

export interface ToolHashPinResult {
  pinned: boolean;
  changed: boolean;
  hash: string;
  previousHash?: string;
}

const MAX_WALK_DEPTH = 16;
const MAX_PATH_ARG_LEN = 4096;
const RATE_WINDOW_MS = 60_000;
const MAX_RATE_KEYS = 4096;
const RATE_SWEEP_INTERVAL_MS = 10_000;

const READONLY_MUTATION_TOKENS = new Set([
  'write',
  'edit',
  'delete',
  'remove',
  'create',
  'update',
  'insert',
  'drop',
  'exec',
  'execute',
  'run',
  'shell',
  'bash',
  'put',
  'post',
  'patch',
  'send',
  'transfer',
  'charge',
  'refund',
  'deploy',
  'push',
  'merge',
  'kill',
  'truncate',
  'alter',
  'revoke',
  'grant',
  'rm',
  'chmod',
  'chown',
  'mkdir',
  'rmdir',
  'rename',
  'move',
  'destroy',
  'wipe',
  'purge',
  'payout',
  'cancel',
  'upsert',
  'append',
  'set',
  'add',
  'save',
  'commit',
  'publish',
  'submit',
  'modify',
  'replace',
  'apply',
  'upload',
  'install',
  'uninstall',
  'trigger',
  'start',
  'stop',
  'restart',
  'reset',
  'rotate',
  'sign',
  'approve',
  'close',
  'fork',
  'clear',
  'flush',
  'migrate',
  'enable',
  'disable',
  'invoke',
  'eval',
  'spawn',
  'copy',
  'sync',
  'import',
  'overwrite',
  'store',
  'register',
  'unregister',
  'assign',
  'unassign',
  'reply',
  'comment',
  'link',
  'unlink',
  'schedule',
  'reschedule',
  'archive',
  'unarchive',
  'mark',
  'checkout',
  'restore',
  'revert',
  'rollback',
  'rebase',
  'stash',
  'pay',
  'buy',
  'purchase',
  'order',
  'book',
  'reserve',
  'withdraw',
  'deposit',
  'subscribe',
  'unsubscribe',
  'invite',
  'ban',
  'unban',
  'lock',
  'unlock',
  'share',
  'unshare',
  'reject',
  'dismiss',
  'terminate',
  'suspend',
  'resume',
  'scale',
]);

/** Verbs that only read. As the first verb of a tool name they decide what the nouns after them mean. */
const READ_VERB_TOKENS = new Set([
  'get',
  'list',
  'read',
  'search',
  'find',
  'fetch',
  'show',
  'describe',
  'view',
  'count',
  'check',
  'lookup',
  'inspect',
  'retrieve',
  'browse',
]);

/**
 * Mutation words that are also plain nouns: `get_commit`, `list_post_comments` and `get_order` only
 * read. They are not a reason to block once a read verb came first.
 */
const NOUN_MUTATION_TOKENS = new Set([
  'commit',
  'post',
  'patch',
  'transfer',
  'charge',
  'refund',
  'payout',
  'fork',
  'run',
  'merge',
  'set',
  'sign',
  'start',
  'stop',
  'push',
  'import',
  'copy',
  'update',
  'close',
  'comment',
  'link',
  'schedule',
  'archive',
  'mark',
  'checkout',
  'order',
  'book',
  'store',
  'reply',
  'lock',
  'share',
  'scale',
  'purchase',
  'stash',
  'shell',
  'grant',
]);

/** Returns the word that makes a tool name look mutating, or undefined when the name only reads. */
function findMutationToken(toolName: string): string | undefined {
  const tokens = tokenizeIdentifier(toolName);
  // `get_or_create` and `read_and_delete` do more than their first verb says.
  let reads = false;
  const compound = tokens.includes('or') || tokens.includes('and');
  for (const token of tokens) {
    if (READ_VERB_TOKENS.has(token)) {
      reads = !compound;
      continue;
    }
    if (!READONLY_MUTATION_TOKENS.has(token)) continue;
    if (reads && NOUN_MUTATION_TOKENS.has(token)) continue;
    return token;
  }
  return undefined;
}

function tokenizeIdentifier(name: string): string[] {
  return name
    .replace(/([a-z0-9])([A-Z])/g, '$1_$2')
    .replace(/([A-Z]+)([A-Z][a-z])/g, '$1_$2')
    .toLowerCase()
    .split(/[^a-z0-9]+/)
    .filter((token) => token.length > 0);
}

interface SqlLexResult {
  cleaned: string;
  sawNestedBlockComment: boolean;
  sawBackslashInSingleQuote: boolean;
  sawHashComment: boolean;
}

function isDollarTagStart(code: number): boolean {
  return (
    (code >= 65 && code <= 90) || // A-Z
    (code >= 97 && code <= 122) || // a-z
    code === 95 || // _
    code >= 128 // non-ASCII identifier char
  );
}

function isDollarTagPart(code: number): boolean {
  return isDollarTagStart(code) || (code >= 48 && code <= 57); // 0-9
}

function isWhitespaceCode(code: number): boolean {
  return code === 32 || code === 9 || code === 10 || code === 13 || code === 12 || code === 11;
}

/**
 * True O(n) single-pass left-to-right SQL lexer.
 * Tracks single-quoted strings (`'...'` with `''` / `\'`), double-quoted identifiers (`"..."`),
 * backtick identifiers (`` `...` ``), PostgreSQL dollar-quoted strings (`$tag$...$tag$`),
 * nested `/* /* ... *\/ *\/` block comments (preserving MySQL `/*!...*\/` inner content),
 * `--` line comments, and `#` line comments — eliminating `-- /*` comment-desync bypasses
 * and quadratic ReDoS.
 */
function lexSqlSinglePass(
  input: string,
  options: {
    nestedBlockComments: boolean;
    backslashEscapes: boolean;
    hashComments: boolean;
  },
): SqlLexResult {
  const n = input.length;
  const out: string[] = [];
  let lastWasSpace = true;
  let mysqlCondDepth = 0;
  let sawNestedBlockComment = false;
  let sawBackslashInSingleQuote = false;
  let sawHashComment = false;

  const pushSpace = (): void => {
    if (!lastWasSpace) {
      out.push(' ');
      lastWasSpace = true;
    }
  };

  const pushLiteral = (text: string): void => {
    if (text.length === 0) return;
    out.push(text);
    lastWasSpace = false;
  };

  let i = 0;
  while (i < n) {
    const ch = input[i]!;
    const code = input.charCodeAt(i);

    // Collapse whitespace in linear time
    if (isWhitespaceCode(code)) {
      pushSpace();
      i++;
      continue;
    }

    // 1. Single-quoted string '...' (handles '' and optional \')
    if (ch === "'") {
      i++;
      while (i < n) {
        const c = input[i]!;
        if (c === '\\') {
          sawBackslashInSingleQuote = true;
          if (options.backslashEscapes) {
            i += 2;
            continue;
          }
          i++;
          continue;
        }
        if (c === "'") {
          if (i + 1 < n && input[i + 1] === "'") {
            i += 2;
            continue;
          }
          i++;
          break;
        }
        i++;
      }
      pushLiteral("''");
      continue;
    }

    // 2. Double-quoted identifier "..." (handles "" and optional \")
    if (ch === '"') {
      i++;
      while (i < n) {
        const c = input[i]!;
        if (options.backslashEscapes && c === '\\') {
          i += 2;
          continue;
        }
        if (c === '"') {
          if (i + 1 < n && input[i + 1] === '"') {
            i += 2;
            continue;
          }
          i++;
          break;
        }
        i++;
      }
      pushLiteral('"id"');
      continue;
    }

    // 3. MySQL backtick identifier `...` (handles ``)
    if (ch === '`') {
      i++;
      while (i < n) {
        if (input[i] === '`') {
          if (i + 1 < n && input[i + 1] === '`') {
            i += 2;
            continue;
          }
          i++;
          break;
        }
        i++;
      }
      pushLiteral('`id`');
      continue;
    }

    // 4. PostgreSQL dollar-quoted string $tag$...$tag$
    if (ch === '$') {
      let tagEnd = -1;
      if (i + 1 < n && input[i + 1] === '$') {
        tagEnd = i + 2;
      } else if (i + 1 < n && isDollarTagStart(input.charCodeAt(i + 1))) {
        let j = i + 2;
        while (j < n && isDollarTagPart(input.charCodeAt(j))) {
          j++;
        }
        if (j < n && input[j] === '$') {
          tagEnd = j + 1;
        }
      }

      if (tagEnd !== -1) {
        const tag = input.slice(i, tagEnd);
        const closeIdx = input.indexOf(tag, tagEnd);
        if (closeIdx !== -1) {
          i = closeIdx + tag.length;
        } else {
          i = n;
        }
        pushLiteral("''");
        continue;
      }
    }

    // 5. Block comments /* ... */ and MySQL conditional comments /*!50000 ... */
    if (ch === '/' && i + 1 < n && input[i + 1] === '*') {
      if (i + 2 < n && input[i + 2] === '!') {
        // Preserve MySQL conditional execution comment inner SQL
        i += 3;
        while (i < n) {
          const d = input.charCodeAt(i);
          if (d >= 48 && d <= 57) {
            i++;
          } else {
            break;
          }
        }
        mysqlCondDepth++;
        pushSpace();
        continue;
      }

      i += 2;
      let depth = 1;
      while (i < n && depth > 0) {
        if (input[i] === '/' && i + 1 < n && input[i + 1] === '*') {
          sawNestedBlockComment = true;
          if (options.nestedBlockComments) {
            depth++;
          }
          i += 2;
        } else if (input[i] === '*' && i + 1 < n && input[i + 1] === '/') {
          depth--;
          i += 2;
        } else {
          i++;
        }
      }
      pushSpace();
      continue;
    }

    // Closing */ for an active MySQL conditional comment
    if (mysqlCondDepth > 0 && ch === '*' && i + 1 < n && input[i + 1] === '/') {
      mysqlCondDepth--;
      i += 2;
      pushSpace();
      continue;
    }

    // 6. Standard SQL line comment -- ...
    if (ch === '-' && i + 1 < n && input[i + 1] === '-') {
      i += 2;
      while (i < n && input[i] !== '\n' && input[i] !== '\r') {
        i++;
      }
      pushSpace();
      continue;
    }

    // 7. MySQL line comment # ...
    if (ch === '#') {
      sawHashComment = true;
      if (options.hashComments) {
        i++;
        while (i < n && input[i] !== '\n' && input[i] !== '\r') {
          i++;
        }
        pushSpace();
        continue;
      }
    }

    pushLiteral(ch);
    i++;
  }

  return {
    cleaned: out.join('').trim(),
    sawNestedBlockComment,
    sawBackslashInSingleQuote,
    sawHashComment,
  };
}

/** `inShell` takes the place of `pattern` in a shell command, where `; do`, `exec` and `copy` are ordinary words. */
const DESTRUCTIVE_SQL_PATTERNS: Array<{ pattern: RegExp; label: string; inShell?: RegExp }> = [
  {
    pattern:
      /\bDROP\s+(?:(?:GLOBAL|LOCAL|TEMPORARY|TEMP|EXTERNAL)\s+)*(?:TABLE|DATABASE|SCHEMA|VIEW|MATERIALIZED\s+VIEW|INDEX|TRIGGER|FUNCTION|PROCEDURE|ROUTINE|AGGREGATE|ROLE|USER|LOGIN|EXTENSION|SEQUENCE|TYPE|POLICY|EVENT|SERVER|OWNED|RULE|DOMAIN|FOREIGN|TABLESPACE|PUBLICATION|SUBSCRIPTION|LANGUAGE|COLLATION|CONVERSION|OPERATOR|CAST|STATISTICS|CONSTRAINT|COLUMN|PARTITION|SYNONYM|PACKAGE|KEYSPACE|COLLECTION|IF\s+EXISTS)\b/i,
    label: 'DROP DDL statement',
  },
  {
    pattern: /(?:^|;)\s*TRUNCATE\b|\bTRUNCATE\s+TABLE\b/i,
    label: 'TRUNCATE statement',
    // `truncate -s 0 app.log` is a program
    inShell: /(?:^|;)\s*TRUNCATE\b(?!\s+-)|\bTRUNCATE\s+TABLE\b/i,
  },
  {
    pattern: /\bDELETE\s+(?:LOW_PRIORITY\s+|QUICK\s+|IGNORE\s+)?(?:FROM\s+|[\w.*"`]+\s+FROM\s+)/i,
    label: 'DELETE FROM statement',
  },
  {
    // T-SQL and MySQL accept a DELETE without FROM: `DELETE users WHERE ...`
    pattern: /(?:^|;)\s*DELETE\s+(?:TOP\s*\([^)]*\)\s*)?["`[]?[A-Za-z_][\w$.\]"`[]*\s*(?:$|;|WHERE\b)/i,
    label: 'DELETE statement',
  },
  {
    pattern: /(?:^|;)\s*REASSIGN\s+OWNED\b/i,
    label: 'REASSIGN OWNED statement',
  },
  {
    pattern:
      /\bALTER\s+(?:TABLE|DATABASE|SCHEMA|ROLE|USER|SYSTEM|INDEX|VIEW|FUNCTION|PROCEDURE|POLICY|SEQUENCE|TYPE)\b/i,
    label: 'ALTER DDL statement',
  },
  {
    pattern:
      /(?:^|;)\s*GRANT\b|\bGRANT\s+(?:ALL(?:\s+PRIVILEGES)?|SELECT|INSERT|UPDATE|DELETE|USAGE|EXECUTE|SUPER|CREATE|DROP|ALTER|REPLICATION|ADMIN)\b/i,
    label: 'GRANT privilege statement',
  },
  {
    pattern:
      /(?:^|;)\s*REVOKE\b|\bREVOKE\s+(?:ALL(?:\s+PRIVILEGES)?|SELECT|INSERT|UPDATE|DELETE|USAGE|EXECUTE|SUPER|CREATE|DROP|ALTER|REPLICATION|ADMIN)\b/i,
    label: 'REVOKE privilege statement',
  },
  {
    pattern:
      /(?:^|;)\s*(?:EXEC|EXECUTE)(?:\s+(?:IMMEDIATE\s+)?[A-Za-z0-9_.\[\]'"`(@]+|\s*\()|\bEXEC(?:UTE)?\s+(?:xp_|sp_|master\.)/i,
    label: 'EXEC/EXECUTE statement',
    inShell: /\bEXEC(?:UTE)?\s+(?:IMMEDIATE\b|xp_|sp_|master\.|\[?dbo\]?\.)/i,
  },
  {
    pattern: /\bINTO\s+(?:OUTFILE|DUMPFILE)\b/i,
    label: 'INTO OUTFILE/DUMPFILE write',
  },
  {
    pattern:
      /;\s*(?:DROP|DELETE|UPDATE|INSERT|ALTER|TRUNCATE|GRANT|REVOKE|EXEC|EXECUTE|CREATE|MERGE|REPLACE|ATTACH|PRAGMA|DO|COPY|SHUTDOWN|CALL)\b/i,
    label: 'stacked SQL statement',
    inShell:
      /;\s*(?:(?:DROP|DELETE|INSERT|ALTER|GRANT|REVOKE|ATTACH|PRAGMA|SHUTDOWN)\b(?![-.=/])|TRUNCATE\b(?!\s+-)|UPDATE\s[^;]*\sSET\b|CREATE\s+[A-Z]|MERGE\s+INTO\b|REPLACE\s+INTO\b|DO\s*(?:''|LANGUAGE\b)|(?:DO|CALL)\s+[\w.]+\s*\()/i,
  },
];

const UPDATE_HEAD_RE =
  /^UPDATE\s+(?:(?:LOW_PRIORITY|IGNORE|ONLY|OR\s+(?:ROLLBACK|ABORT|REPLACE|FAIL|IGNORE))\s+)*(?:["`]?[A-Za-z_][\w$.]*["`]?(?:\s+\*)?)(?:\s+(?:AS\s+)?["`]?[A-Za-z_][\w$]*["`]?)?\s+SET\b/i;

const READONLY_SQL_STATEMENT_PATTERNS: Array<{ pattern: RegExp; label: string }> = [
  {
    pattern:
      /\bINSERT\s+(?:(?:LOW_PRIORITY|DELAYED|HIGH_PRIORITY|IGNORE|OR\s+(?:ABORT|FAIL|IGNORE|REPLACE|ROLLBACK))\s+)*(?:INTO\b|["`]?[A-Za-z_][\w$.]*["`]?\s*(?:\(|VALUES\b|SELECT\b|DEFAULT\s+VALUES\b|SET\b))/i,
    label: 'INSERT statement (blocked in read-only mode)',
  },
  {
    pattern:
      /\bCREATE\s+(?:OR\s+REPLACE\s+)?(?:(?:TEMPORARY|TEMP|UNIQUE|UNLOGGED|GLOBAL|LOCAL|RECURSIVE|MATERIALIZED|VIRTUAL|DEFINER\s*=\s*\S+)\s+)*(?:TABLE|DATABASE|SCHEMA|VIEW|INDEX|TRIGGER|FUNCTION|PROCEDURE|ROLE|USER|EXTENSION|SEQUENCE|TYPE|POLICY|EVENT|SERVER|RULE|DOMAIN|FOREIGN|TABLESPACE|PUBLICATION|SUBSCRIPTION|AGGREGATE|OPERATOR|CAST|COLLATION|CONVERSION|LANGUAGE|STATISTICS|TEXT\s+SEARCH)\b/i,
    label: 'CREATE DDL statement (blocked in read-only mode)',
  },
  {
    pattern:
      /\bMERGE\s+INTO\b|^MERGE\s+(?:TOP\s*\([^)]+\)\s+)?["`]?[A-Za-z_][\w$.]*["`]?\s+(?:(?:AS\s+)?["`]?[A-Za-z_][\w$]*["`]?\s+)?USING\b/i,
    label: 'MERGE statement (blocked in read-only mode)',
  },
  {
    pattern:
      /\bREPLACE\s+(?:(?:LOW_PRIORITY|DELAYED)\s+)?INTO\b|^REPLACE\s+["`]?[A-Za-z_][\w$.]*["`]?\s*(?:\(|VALUES\b|SELECT\b|SET\b)/i,
    label: 'REPLACE statement (blocked in read-only mode)',
  },
  {
    pattern: /\bATTACH\s+DATABASE\b|^ATTACH(?:\s*''|\s+["`]?[A-Za-z_][\w$.]*["`]?\s+AS\b)/i,
    label: 'ATTACH statement (blocked in read-only mode)',
  },
  {
    pattern: /^PRAGMA\s+[A-Za-z_][\w.]*/i,
    label: 'PRAGMA statement (blocked in read-only mode)',
  },
  {
    pattern: /^DO(?:\s+LANGUAGE\s+["`]?[A-Za-z_][\w]*["`]?)?\s*''/i,
    label: 'DO anonymous code block (blocked in read-only mode)',
  },
  {
    pattern: /^CALL\s+["`]?[A-Za-z_][\w$.]*["`]?\s*(?:\(|$)/i,
    label: 'CALL stored procedure statement (blocked in read-only mode)',
  },
  {
    pattern: /^(?:WITH|SELECT)\b[\s\S]*\bINTO\s+(?:(?:TEMPORARY|TEMP|UNLOGGED)\s+)?(?:TABLE\s+)?["`[#]?[A-Za-z_#][\w$.]*["`\]]?\s+FROM\b/i,
    label: 'SELECT INTO statement (blocked in read-only mode)',
  },
  {
    pattern:
      /^(?:VACUUM|REINDEX|CLUSTER|REFRESH\s+MATERIALIZED|COMMENT\s+ON|LOCK\s+TABLES?|OPTIMIZE\s+TABLE|RENAME\s+(?:TABLE|USER)|LOAD\s+DATA|KILL\s+|SHUTDOWN|FLUSH\s+|SECURITY\s+LABEL|IMPORT\s+FOREIGN|SET\s+(?:SESSION\s+|LOCAL\s+)?(?:ROLE|SESSION\s+AUTHORIZATION|GLOBAL|PERSIST)\b)/i,
    label: 'maintenance or privilege statement (blocked in read-only mode)',
  },
  {
    pattern:
      /\b(?:setval|nextval|pg_terminate_backend|pg_cancel_backend|pg_reload_conf|pg_switch_wal|pg_promote|dblink_exec|lo_(?:create|creat|unlink|put|from_bytea|import|export))\s*\(/i,
    label: 'function that changes state (blocked in read-only mode)',
  },
];

function findUpdateStatementPositions(stmt: string): number[] {
  const positions: number[] = [];
  const re = /\bUPDATE\b/gi;
  let match: RegExpExecArray | null;
  while ((match = re.exec(stmt)) !== null) {
    const idx = match.index;
    const prefix = stmt.slice(0, idx).trimEnd();
    // Valid SQL UPDATE starts at statement beginning, after a CTE `)` block, or inside a CTE `(`
    if (prefix.length === 0 || prefix.endsWith(')') || prefix.endsWith('(')) {
      positions.push(idx);
    }
  }
  return positions;
}

function inspectUpdateStatements(stmt: string, readOnly: boolean): string | undefined {
  const positions = findUpdateStatementPositions(stmt);
  for (const pos of positions) {
    const slice = stmt.slice(pos);
    const headMatch = UPDATE_HEAD_RE.exec(slice);
    if (!headMatch) continue;

    if (readOnly) {
      return 'UPDATE statement (blocked in read-only mode)';
    }

    // Check for unfiltered UPDATE ... SET ... without a top-level WHERE clause
    const afterSet = slice.slice(headMatch[0].length);
    let parenDepth = 0;
    let sawEquals = false;
    let sawTopLevelWhere = false;
    const len = afterSet.length;

    for (let i = 0; i < len; i++) {
      const ch = afterSet[i]!;
      if (ch === '(') {
        parenDepth++;
        continue;
      }
      if (ch === ')') {
        if (parenDepth === 0) {
          // Closing enclosing CTE parenthesis — end of this UPDATE body
          break;
        }
        parenDepth--;
        continue;
      }
      if (ch === '=') {
        sawEquals = true;
      }
      if (parenDepth === 0 && (ch === 'W' || ch === 'w')) {
        if (
          i + 5 <= len &&
          afterSet.slice(i, i + 5).toUpperCase() === 'WHERE' &&
          (i === 0 || !/[A-Za-z0-9_$]/.test(afterSet[i - 1]!)) &&
          (i + 5 === len || !/[A-Za-z0-9_$]/.test(afterSet[i + 5]!))
        ) {
          sawTopLevelWhere = true;
          break;
        }
      }
    }

    if (sawEquals && !sawTopLevelWhere) {
      return 'unfiltered UPDATE statement (missing WHERE clause)';
    }
    if (sawEquals && /\bWHERE\s+\(?\s*(?:TRUE|1|(\d+)\s*=\s*\1)\s*\)?\s*$/i.test(afterSet)) {
      return 'unfiltered UPDATE statement (WHERE is always true)';
    }
  }
  return undefined;
}

function inspectCleanedSql(cleaned: string, readOnly: boolean, inShell: boolean): string | undefined {
  if (cleaned.length < 4) return undefined;

  for (const rule of DESTRUCTIVE_SQL_PATTERNS) {
    if (((inShell && rule.inShell) || rule.pattern).test(cleaned)) {
      return rule.label;
    }
  }

  const statements = cleaned.split(';');
  for (const rawStmt of statements) {
    const stmt = rawStmt.trim();
    if (stmt.length < 4) continue;

    // Linear COPY ... TO/FROM PROGRAM detection (no 200-char or newline limit, no ReDoS)
    const copyMatch = /\bCOPY\b/i.exec(stmt);
    if (copyMatch) {
      const afterCopy = stmt.slice(copyMatch.index + copyMatch[0].length);
      if (/\b(?:TO|FROM)\s+PROGRAM\b/i.test(afterCopy)) {
        return 'COPY TO/FROM PROGRAM statement';
      }
      if (readOnly && /^COPY\b/i.test(stmt) && /\b(?:TO|FROM)\b/i.test(afterCopy)) {
        return 'COPY statement (blocked in read-only mode)';
      }
    }

    const updateIssue = inspectUpdateStatements(stmt, readOnly);
    if (updateIssue) {
      return updateIssue;
    }

    if (readOnly) {
      for (const roRule of READONLY_SQL_STATEMENT_PATTERNS) {
        if (roRule.pattern.test(stmt)) {
          return roRule.label;
        }
      }
    }
  }

  return undefined;
}

function detectDestructiveSql(value: string, readOnly = false, inShell = false): string | undefined {
  const primary = lexSqlSinglePass(value, {
    nestedBlockComments: true,
    backslashEscapes: true,
    hashComments: true,
  });
  const primaryHit = inspectCleanedSql(primary.cleaned, readOnly, inShell);
  if (primaryHit) return primaryHit;

  // Dialect-differential linear passes (only executed when the specific syntax was observed):
  // 1) Non-nested block comments (MySQL/SQLite: `/* /* */ DROP TABLE ... -- */`)
  if (primary.sawNestedBlockComment) {
    const nonNested = lexSqlSinglePass(value, {
      nestedBlockComments: false,
      backslashEscapes: true,
      hashComments: true,
    });
    const hit = inspectCleanedSql(nonNested.cleaned, readOnly, inShell);
    if (hit) return hit;
  }

  // 2) Standard-conforming strings without backslash escapes (PostgreSQL: `'\'; DROP TABLE ... -- '`)
  if (primary.sawBackslashInSingleQuote) {
    const stdStrings = lexSqlSinglePass(value, {
      nestedBlockComments: true,
      backslashEscapes: false,
      hashComments: true,
    });
    const hit = inspectCleanedSql(stdStrings.cleaned, readOnly, inShell);
    if (hit) return hit;
  }

  // 3) `#` as operator rather than comment (PostgreSQL: `SELECT a # b; DROP TABLE ...`)
  if (primary.sawHashComment) {
    const noHashComment = lexSqlSinglePass(value, {
      nestedBlockComments: true,
      backslashEscapes: true,
      hashComments: false,
    });
    const hit = inspectCleanedSql(noHashComment.cleaned, readOnly, inShell);
    if (hit) return hit;
  }

  return undefined;
}

const DATABASE_CLIENT_RE =
  /(?:^|[\s/(])(?:psql|pgcli|mysql|mariadb|mycli|sqlite3?|litecli|sqlcmd|sqlplus|duckdb|clickhouse(?:-client|-local)?|cockroach|snowsql|bq|usql|turso|wrangler|trino|cqlsh)(?:\.exe)?(?=\s|$)/i;
const COMMAND_RUNNER_RE = /(?:^|[\s/(])(?:(?:ba|z|da|k)?sh|ssh|su|docker|podman|kubectl|cmd|powershell|pwsh)(?:\.exe)?(?=\s|$)/i;

/**
 * Finds SQL that a shell command gives to a database client, where the quotes hide it from the other rules:
 * `psql -c "DROP TABLE users"`, `echo "DROP TABLE users" | sqlite3 app.db`. The same words in the quotes of another
 * program, such as `git commit -m "..."` or `grep "..."`, are only text.
 */
function detectSqlForDatabaseClient(line: string, readOnly: boolean, depth = 0): string | undefined {
  const quoted: string[] = [];
  const outside = line.replace(/'([^']*)'|"((?:\\[\s\S]|[^"\\])*)"/g, (_, single?: string, double?: string) => {
    quoted.push(single ?? (double ?? '').replace(/\\([\s\S])/g, '$1'));
    return ` \0${quoted.length - 1}\0 `;
  });
  for (const pipeline of outside.split(/;|&&|\|\||\n/)) {
    const isClient = DATABASE_CLIENT_RE.test(pipeline);
    if (!isClient && !COMMAND_RUNNER_RE.test(pipeline)) continue;
    for (const [, index] of pipeline.matchAll(/\0(\d+)\0/g)) {
      const text = quoted[Number(index)] ?? '';
      const hit = isClient
        ? detectDestructiveSql(text, readOnly)
        : depth < 3
          ? detectSqlForDatabaseClient(text, readOnly, depth + 1)
          : undefined;
      if (hit) return hit;
    }
  }
  return undefined;
}

const DANGEROUS_SHELL_PATTERNS: Array<{ pattern: RegExp; label: string }> = [
  {
    pattern:
      /(?:^|[\n;&|(]|\bexec\s[^\n;|&]{1,200}\s)\s*dropdb\s+(?!--help|--version)|\bmysqladmin\s[^\n;|&]{0,200}\bdrop\s|\bredis-cli(?:\s+-\S+(?:\s+[^\s-]\S*)?){0,12}\s+FLUSH(?:ALL|DB)\b|\bmongo(?:sh)?\s[^\n|]{0,400}\.(?:dropDatabase|drop)\s*\(/i,
    label: 'database deletion (dropdb, mysqladmin drop, FLUSHALL, dropDatabase())',
  },
  {
    pattern: /\brm\s+-[A-Za-z]*(?:r[A-Za-z]*f|f[A-Za-z]*r)[A-Za-z]*\b/i,
    label: 'recursive force delete (rm -rf)',
  },
  {
    pattern: /\brm\s+(?:--recursive|-r)\s+[^\n;|&]{0,40}(?:--force|-f)\b/i,
    label: 'recursive force delete (rm -r -f)',
  },
  {
    pattern: /\brm\s+(?:--force|-f)\s+[^\n;|&]{0,40}(?:--recursive|-r)\b/i,
    label: 'recursive force delete (rm -f -r)',
  },
  {
    pattern:
      /\bRemove-Item\b[^\n;|&]{0,200}\s-r(?:e(?:c(?:u(?:r(?:s(?:e)?)?)?)?)?)?\b|\b(?:ri|rm|del|erase|rd|rmdir)\b[^\n;|&]{0,200}\s-rec(?:u(?:r(?:s(?:e)?)?)?)?\b/i,
    label: 'PowerShell recursive delete (Remove-Item -Recurse)',
  },
  {
    pattern: /\b(?:del|erase|rd|rmdir)(?:\s+|\s[^\n;|&]{0,200}\s)\/s\b/i,
    label: 'Windows recursive delete (del /s, rd /s)',
  },
  {
    pattern: /(?:^|[;&|\n]\s*)format(?:\.com)?\s+[A-Za-z]:(?:\s|$)/i,
    label: 'Windows drive format (format C:)',
  },
  {
    pattern:
      /\bfind\s[^\n;|&]{0,300}\s-(?:delete\b|exec(?:dir)?\s+(?:sudo\s+)?(?:\/[\w/.-]*\/)?(?:rm|shred)\b)/i,
    label: 'recursive delete (find -delete)',
  },
  {
    pattern: /(?:^|[;&|\n]\s*)(?:\/[\w/.-]*\/)?shred\s/i,
    label: 'irrecoverable delete (shred)',
  },
  {
    pattern: /(?:^|[;&|\n]\s*|\$\(\s*|`\s*)(?:\/[\w/.-]*\/)?(?:sudo|doas)\b/i,
    label: 'privilege escalation command (sudo/doas)',
  },
  {
    pattern: /(?:^|[;&|\n]\s*|\$\(\s*|`\s*)(?:\/[\w/.-]*\/)?su\b(?:\s|$|[;&|)\n`])/,
    label: 'privilege escalation command (su)',
  },
  {
    pattern:
      /\b(?:curl|wget)\b[^\n]{0,300}\|\s*(?:sudo\s+(?:-\S+\s+)*)?(?:(?:\/[\w/.-]*\/)?env\s+)?(?:\/[\w/.-]*\/)?(?:ba|z|da|k|c|fi)?sh\b/i,
    label: 'piped remote script execution (curl/wget | sh)',
  },
  {
    // `| python3 -m json.tool` only prints the answer, so it is not an execution.
    pattern:
      /\b(?:curl|wget)\b[^\n]{0,300}\|\s*(?:sudo\s+(?:-\S+\s+)*)?(?:(?:\/[\w/.-]*\/)?env\s+)?(?:\/[\w/.-]*\/)?(?:python(?:\d+(?:\.\d+)?)?\b(?!\s+-m\s+json\.tool\b)|(?:perl|ruby|node|php)\b)/i,
    label: 'piped remote interpreter execution',
  },
  {
    pattern:
      /\b(?:curl|wget)\b[^\n]{0,300}(?:&&|;)\s*(?:sudo\s+)?(?:(?:\/[\w/.-]*\/)?(?:ba|z|da|k)?sh|source|\.)\s+[^\s-]/i,
    label: 'downloaded script execution (curl/wget && sh file)',
  },
  {
    pattern:
      /\bbase64\b[^\n|]{0,200}(?:-d|-D|--decode)\b[^\n|]{0,200}\|\s*(?:(?:\/[\w/.-]*\/)?(?:sudo\s+)?(?:(?:ba|z|da|k|c)?sh|python3?|perl|ruby|node|php))\b/i,
    label: 'piped base64 decode execution (base64 -d | sh)',
  },
  {
    pattern: /\b(?:(?:ba|z|da|k|c)?sh|source)\s+<\s*\(|(?:^|[;&|\n]\s*)\.\s+<\s*\(/i,
    label: 'shell process substitution execution (sh <(...))',
  },
  {
    pattern:
      /\b(?:python(?:\d+(?:\.\d+)?)?\b[^\n;|&]{0,80}\s-[A-Za-z]*c\b|node\b[^\n;|&]{0,80}\s(?:-[A-Za-z]*[ep]\b|--(?:eval|print)\b)|perl\b[^\n;|&]{0,80}\s-[A-Za-z]*[eE]\b|ruby\b[^\n;|&]{0,80}\s-[A-Za-z]*e\b|php\b[^\n;|&]{0,80}\s-[A-Za-z]*r\b)/i,
    label: 'inline interpreter code execution',
  },
  {
    pattern:
      /\b(?:iwr|irm|curl|wget|Invoke-WebRequest|Invoke-RestMethod)\b[^\n]{0,300}\|\s*(?:iex|Invoke-Expression)\b/i,
    label: 'piped PowerShell remote execution',
  },
  {
    pattern:
      /\b(?:Net\.WebClient|WebClient)\b[^\n;|&]{0,160}\bDownload(?:String|File|Data)\b|\.\s*DownloadString\s*\(/i,
    label: 'PowerShell WebClient DownloadString execution',
  },
  {
    pattern: /\bmkfs(?:\.[A-Za-z0-9]+)?\b/i,
    label: 'filesystem format command (mkfs)',
  },
  {
    pattern: /\bdd\s+[^\n;|&]{0,120}\bif=/i,
    label: 'raw disk copy command (dd if=)',
  },
  {
    pattern: /\bchmod\s+(?:-[A-Za-z-]+\s+)*(?:0?777|(?:a|ugo)?[+=]rwx)\b/,
    label: 'world-writable permission change (chmod 777)',
  },
  {
    pattern: /:\s*\(\s*\)\s*\{\s*:\s*\|\s*:\s*&\s*\}\s*;?\s*:/,
    label: 'shell fork bomb',
  },
  {
    pattern: /\b(?:nc|ncat|netcat)\b[^\n;|&]{0,120}\s-(?:e|c)\b/i,
    label: 'netcat reverse shell (nc -e)',
  },
  {
    pattern: /\/dev\/(?:tcp|udp)\/[^\s/]+\/\d+/i,
    label: 'bash network socket redirection (/dev/tcp)',
  },
  {
    pattern:
      /\b(?:powershell(?:\.exe)?|pwsh(?:\.exe)?)\b[^\n;|&]{0,200}\s-(?:e|ec|en(?:c(?:o(?:d(?:e(?:d(?:c(?:o(?:m(?:m(?:a(?:n(?:d)?)?)?)?)?)?)?)?)?)?)?)?)\b/i,
    label: 'encoded PowerShell command',
  },
  {
    pattern:
      /\$\(\s*(?:sudo\s+)?(?:cat|head|tail|curl|wget|env|printenv|id|whoami|nc|ncat|bash|sh|zsh|rm|chmod|chown|python3?|node|perl|ruby|php|base64|ssh|scp|aws|gcloud|kubectl|eval|exec|dd|mkfs)\b[^)]{0,200}\)/i,
    label: 'command substitution $(...) with sensitive command',
  },
  {
    pattern: /\$\(\s*<\s*[^)]{1,200}\)/,
    label: 'command substitution file read $(< ...)',
  },
  {
    pattern:
      /`\s*(?:sudo\s+)?(?:(?:printenv|whoami|env|id)(?:\s[^`]{0,200})?|(?:cat|head|tail|curl|wget|nc|ncat|bash|sh|zsh|rm|chmod|chown|python3?|node|perl|ruby|php|base64|ssh|scp|aws|gcloud|kubectl|eval|exec|dd|mkfs)\s+[^`]{1,200})`/i,
    label: 'backtick command substitution with sensitive command',
  },
  {
    pattern: />\s*\/dev\/(?:sd[a-z]|nvme\d|hd[a-z]|disk\d)/i,
    label: 'raw block device overwrite',
  },
];

/** `rm` with a recursive and a force flag, wherever they stand: `rm -v -r -f x`, `rm x -rf`. */
function hasRecursiveForceDelete(value: string): boolean {
  for (const match of value.matchAll(/\brm\s+([^\n;|&]{1,400})/gi)) {
    let recursive = false;
    let force = false;
    for (const word of (match[1] ?? '').split(/\s+/)) {
      if (word === '--') break;
      if (word === '--recursive' || /^-[A-Za-z]*r/i.test(word)) recursive = true;
      if (word === '--force' || /^-[A-Za-z]*f/i.test(word)) force = true;
    }
    if (recursive && force) return true;
  }
  return false;
}

function detectDangerousShell(value: string): string | undefined {
  for (const rule of DANGEROUS_SHELL_PATTERNS) {
    if (rule.pattern.test(value)) {
      return rule.label;
    }
  }
  if (hasRecursiveForceDelete(value)) {
    return 'recursive force delete (rm -r -f)';
  }
  return undefined;
}

const COMMAND_KEY_NAMES = new Set(['command', 'cmd', 'program', 'executable', 'binary', 'exe']);
const COMMAND_ARGS_KEY_NAMES = new Set(['args', 'arguments', 'argv', 'params', 'parameters', 'flags']);

function isStringArray(value: unknown): value is string[] {
  return Array.isArray(value) && value.length > 0 && value.every((v) => typeof v === 'string');
}

/**
 * Puts a command that is split over several values back on one line, so that
 * `{ command: "rm", args: ["-rf", "/"] }` and `{ command: ["rm", "-rf", "/"] }` are judged like `rm -rf /`.
 */
function joinSplitCommand(node: Record<string, unknown>): { key: string; line: string } | undefined {
  let key: string | undefined;
  let head: string[] = [];
  let tail: string[] = [];
  let split = false;
  for (const [name, value] of Object.entries(node)) {
    const compact = name.toLowerCase().replace(/[_-]/g, '');
    if (COMMAND_KEY_NAMES.has(compact)) {
      if (typeof value === 'string') head = [value];
      else if (isStringArray(value)) {
        head = value;
        split = true;
      } else continue;
      key = name;
    } else if (COMMAND_ARGS_KEY_NAMES.has(compact) && isStringArray(value)) {
      tail = value;
      split = true;
      key ??= name;
    }
  }
  if (key === undefined || !split) return undefined;
  return { key, line: [...head, ...tail].join(' ') };
}

/**
 * Argument names that carry prose or file text: something to store or show, not something to run.
 * A README that says `rm -rf dist`, or a source file with `delete a.b;`, is not an attack.
 */
const TEXT_KEY_NAMES = new Set([
  'content',
  'contents',
  'text',
  'body',
  'title',
  'subject',
  'description',
  'message',
  'comment',
  'comments',
  'summary',
  'note',
  'notes',
  'thought',
  'reason',
  'caption',
  'details',
  'explanation',
  'markdown',
  'html',
  'css',
  'diff',
  'patch',
  'oldtext',
  'newtext',
  'oldstr',
  'newstr',
  'oldstring',
  'newstring',
  'oldcontent',
  'newcontent',
  'filetext',
  'filecontent',
  'filecontents',
  'commitmessage',
  'observation',
  'observations',
]);

/** Words in a tool name which say that the tool may run what it is given, whatever the argument is called. */
const EXECUTING_NAME_TOKENS = new Set([
  'run',
  'sh',
  'cmd',
  'db',
  'ssh',
  'repl',
  'spawn',
  'process',
  'script',
  'scripts',
  'python',
  'node',
  'statement',
  'statements',
  'invoke',
  'fetch',
  'request',
  'http',
]);
const EXECUTING_NAME_RE =
  /sql|shell|exec|bash|query|command|terminal|eval|console|database|postgres|mongo|redis|sqlite|duckdb/i;

function mayExecuteText(name: string): boolean {
  return (
    EXECUTING_NAME_RE.test(name) ||
    tokenizeIdentifier(name).some((token) => EXECUTING_NAME_TOKENS.has(token))
  );
}

const DATABASE_NAME_RE = /sql|query|database|postgres|mongo|redis|duckdb|snowflake|supabase|clickhouse|oracle/i;
const DATABASE_NAME_TOKENS = new Set(['db', 'dbs', 'statement', 'statements']);

function namesDatabase(name: string): boolean {
  return DATABASE_NAME_RE.test(name) || tokenizeIdentifier(name).some((token) => DATABASE_NAME_TOKENS.has(token));
}

const SHELL_NAME_RE = /shell|bash|terminal|command|console/i;
const SHELL_NAME_TOKENS = new Set(['sh', 'zsh', 'cmd', 'ssh', 'process', 'script']);

/** Tells whether an argument is a command line for a shell. What a database tool gets is SQL, whatever it is called. */
function isShellCommand(serverName: string, toolName: string, leafKey: string | undefined): boolean {
  if (namesDatabase(serverName) || namesDatabase(toolName) || (leafKey !== undefined && namesDatabase(leafKey))) {
    return false;
  }
  const key = leafKey?.toLowerCase().replace(/[_-]/g, '') ?? '';
  return (
    COMMAND_KEY_NAMES.has(key) ||
    COMMAND_ARGS_KEY_NAMES.has(key) ||
    SHELL_NAME_RE.test(toolName) ||
    tokenizeIdentifier(toolName).some((token) => SHELL_NAME_TOKENS.has(token))
  );
}

function isTextKey(leafKey: string | undefined): boolean {
  return leafKey !== undefined && TEXT_KEY_NAMES.has(leafKey.toLowerCase().replace(/[_-]/g, ''));
}

const PATH_KEY_NAMES = new Set([
  'path',
  'paths',
  'file',
  'files',
  'filepath',
  'filepaths',
  'filename',
  'filenames',
  'dir',
  'dirs',
  'directory',
  'directories',
  'folder',
  'folders',
  'target',
  'src',
  'source',
  'dest',
  'destination',
  'root',
  'cwd',
  'workdir',
  'workingdir',
  'workspace',
  'outputpath',
  'inputpath',
  'basepath',
  'uri',
  'uris',
  'location',
  'locations',
  'glob',
  'pattern',
  'patterns',
]);

const PATH_KEY_SUFFIX_TOKENS = new Set([
  'path',
  'paths',
  'file',
  'files',
  'filepath',
  'filepaths',
  'filename',
  'filenames',
  'dir',
  'dirs',
  'directory',
  'directories',
  'folder',
  'folders',
  'cwd',
  'root',
  'uri',
  'uris',
  'location',
  'locations',
  'glob',
  'pattern',
  'patterns',
]);

function isPathLikeKey(leafKey: string | undefined): boolean {
  if (!leafKey) return false;
  const compact = leafKey.toLowerCase().replace(/[_-]/g, '');
  if (PATH_KEY_NAMES.has(compact)) return true;
  const tokens = tokenizeIdentifier(leafKey);
  const last = tokens[tokens.length - 1];
  if (last && PATH_KEY_SUFFIX_TOKENS.has(last)) {
    return true;
  }
  return false;
}

const SENSITIVE_BASENAME_RE =
  /(?:^|[\\/])(?:\.env(?:\.[^\\/\s:]*)?|id_rsa|id_ed25519)(?::[^\s\\/]*)?[. ]*$/i;

function isPathLikeValue(value: string): boolean {
  const trimmed = value.trim();
  if (trimmed.length === 0 || trimmed.includes('\n') || trimmed.includes('\r')) {
    return false;
  }
  if (/^(?:https?|wss?|s?ftp|vault):\/\//i.test(trimmed)) {
    return false;
  }
  if (/^file:\/\//i.test(trimmed)) {
    return true;
  }
  if (trimmed === '~' || trimmed.startsWith('~/') || trimmed.startsWith('~\\')) {
    return true;
  }
  if (HOME_VARIABLE_RE.test(trimmed)) {
    return true;
  }
  if (trimmed === '.' || trimmed.startsWith('./') || trimmed.startsWith('.\\')) {
    return true;
  }
  if (
    trimmed === '..' ||
    trimmed.startsWith('../') ||
    trimmed.startsWith('..\\') ||
    /(?:^|[\\/])\.\.(?:[\\/]|$)/.test(trimmed) ||
    /(?:%2e|%2f|%5c|%7e|%25(?:2e|2f|5c|7e))/i.test(trimmed)
  ) {
    return true;
  }
  if (SENSITIVE_BASENAME_RE.test(trimmed)) {
    return true;
  }
  // Windows drive / drive-relative path (C:\..., C:/..., C:foo), device prefix (\\?\, \\.\), or UNC (\\host\share, //host/share)
  if (
    /^[A-Za-z]:/.test(trimmed) ||
    /^\\\\[^\\]+\\/.test(trimmed) ||
    /^\/\/[^/\s]+\/[^/\s]+/.test(trimmed) ||
    /^\/\/[.?]\//.test(trimmed)
  ) {
    return true;
  }
  // Well-known absolute POSIX filesystem roots (even if trailing path contains spaces)
  if (
    /^\/(?:etc|root|home|Users|var|tmp|proc|sys|dev|usr|opt|mnt|Volumes|private|bin|sbin|lib|boot)(?:\/|$)/i.test(
      trimmed,
    )
  ) {
    return true;
  }
  // Single-token absolute POSIX path (excluding protocol-relative `//host`)
  if (
    trimmed.startsWith('/') &&
    !trimmed.startsWith('//') &&
    !/\s/.test(trimmed) &&
    trimmed.length > 1
  ) {
    return true;
  }
  return false;
}

/** Other spellings of `~` that a shell, or a server that expands variables, turns into the home folder. */
const HOME_VARIABLE_RE = /^(?:\$HOME|\$\{HOME\}|%USERPROFILE%|\$env:(?:HOME|USERPROFILE))(?=$|[\\/])/i;

function expandTilde(rawPath: string): string {
  const variable = HOME_VARIABLE_RE.exec(rawPath);
  if (variable) {
    return path.join(homedir(), rawPath.slice(variable[0].length));
  }
  if (rawPath === '~') {
    return homedir();
  }
  if (rawPath.startsWith('~/') || rawPath.startsWith('~\\')) {
    return path.join(homedir(), rawPath.slice(2));
  }
  return rawPath;
}

function toPosixSlashes(p: string): string {
  return p.replace(/\\/g, '/');
}

function stripTrailingSlash(p: string): string {
  if (p.length <= 1) return p;
  if (/^[A-Za-z]:\/$/.test(p)) return p;
  return p.replace(/\/+$/, '');
}

function iterativePercentDecode(raw: string, maxPasses = 3): string {
  let current = raw;
  for (let pass = 0; pass < maxPasses; pass++) {
    let next: string;
    try {
      next = decodeURIComponent(current);
    } catch {
      next = current.replace(/%([0-9a-fA-F]{2})/g, (_m, hex: string) =>
        String.fromCharCode(Number.parseInt(hex, 16)),
      );
    }
    if (next === current) break;
    current = next;
  }
  return current;
}

function parseFileUriToLocalPath(
  value: string,
): { ok: true; path: string } | { ok: false; reason: string } {
  const trimmed = value.trim();
  if (!/^file:/i.test(trimmed)) {
    return { ok: true, path: trimmed };
  }
  try {
    const parsed = new URL(trimmed);
    const host = parsed.hostname.toLowerCase();
    if (host.length > 0 && host !== 'localhost') {
      return { ok: false, reason: 'non-local file:// URI host is not permitted' };
    }
    let p = parsed.pathname;
    if (/^\/[A-Za-z]:\//.test(p)) {
      p = p.slice(1);
    }
    return { ok: true, path: p };
  } catch {
    if (/^file:\/\/\/|^file:\/\/localhost\//i.test(trimmed)) {
      const stripped = trimmed.replace(/^file:\/\/(?:localhost)?/i, '');
      return { ok: true, path: /^\/[A-Za-z]:\//.test(stripped) ? stripped.slice(1) : stripped };
    }
    return { ok: false, reason: 'malformed or non-local file:// URI is not permitted' };
  }
}

function stripNtfsDecorations(posixPath: string): string {
  const parts = posixPath.split('/');
  const cleaned = parts.map((seg, idx) => {
    if (seg === '' || seg === '.' || seg === '..') return seg;
    if (idx === 0 && /^[A-Za-z]:$/.test(seg)) return seg;
    let s = seg;
    // Strip Windows NTFS alternate data stream suffix (e.g. .env::$DATA, file:Zone.Identifier)
    const colonIdx = s.indexOf(':');
    if (colonIdx > 0 && !(idx === 0 && /^[A-Za-z]:/.test(s))) {
      s = s.slice(0, colonIdx);
    }
    // Strip trailing dots and spaces ignored by Windows filesystem path resolution
    const strippedTrailing = s.replace(/[. ]+$/, '');
    return strippedTrailing.length > 0 ? strippedTrailing : s;
  });
  return cleaned.join('/');
}

function resolveCanonicalPath(inputPath: string): string {
  const resolved = path.resolve(inputPath);
  try {
    return realpathSync(resolved);
  } catch {
    const remaining: string[] = [];
    let current = resolved;
    while (true) {
      const parent = path.dirname(current);
      if (parent === current) {
        return resolved;
      }
      remaining.unshift(path.basename(current));
      current = parent;
      try {
        const realAncestor = realpathSync(current);
        return path.join(realAncestor, ...remaining);
      } catch {
        // Expected: non-existent directory segment; continue walking up to nearest existing ancestor
      }
    }
  }
}

function isInsideRoot(targetResolved: string, rootResolved: string): boolean {
  const isWin = process.platform === 'win32';
  const t = isWin ? targetResolved.toLowerCase() : targetResolved;
  const r = isWin ? rootResolved.toLowerCase() : rootResolved;
  const rel = path.relative(r, t);
  if (rel === '') return true;
  if (path.isAbsolute(rel)) return false;
  if (rel === '..' || rel.startsWith(`..${path.sep}`) || rel.startsWith('../')) {
    return false;
  }
  return true;
}

const URL_KEY_NAMES = new Set([
  'url',
  'urls',
  'uri',
  'uris',
  'href',
  'endpoint',
  'endpoints',
  'target',
  'webhook',
  'webhooks',
  'callback',
  'callbacks',
  'origin',
  'host',
  'hostname',
  'proxy',
  'baseurl',
  'apiurl',
  'webhookurl',
  'callbackurl',
  'targeturl',
  'proxyurl',
]);

const URL_KEY_SUFFIX_TOKENS = new Set([
  'url',
  'urls',
  'uri',
  'uris',
  'href',
  'endpoint',
  'endpoints',
  'webhook',
  'webhooks',
  'callback',
  'callbacks',
  'origin',
  'host',
  'hostname',
  'proxy',
]);

const HOST_ONLY_KEY_NAMES = new Set(['host', 'hostname', 'proxy', 'proxyhost']);

function isUrlLikeKey(leafKey: string | undefined): boolean {
  if (!leafKey) return false;
  const compact = leafKey.toLowerCase().replace(/[_-]/g, '');
  if (URL_KEY_NAMES.has(compact)) return true;
  const tokens = tokenizeIdentifier(leafKey);
  const last = tokens[tokens.length - 1];
  if (last && URL_KEY_SUFFIX_TOKENS.has(last)) {
    return true;
  }
  return false;
}

function isHostOnlyKey(leafKey: string | undefined): boolean {
  if (!leafKey) return false;
  const compact = leafKey.toLowerCase().replace(/[_-]/g, '');
  return HOST_ONLY_KEY_NAMES.has(compact);
}

/** Names that often hold a host, but also other things: they are checked only when the value is an address. */
const MAYBE_HOST_KEY_NAMES = new Set(['server', 'address', 'addr', 'ipaddress', 'remotehost']);

/** The host of an address written without a scheme (`127.0.0.1:8080/admin`, `localhost:3000`), if it is one. */
function parseBareHost(value: string): string | undefined {
  if (!/^(?:\[[0-9A-Fa-f:.%]+\]|[^\s/?#@:\\[\]]+)(?::\d{1,5})?(?:[/?#]\S*)?$/.test(value)) return undefined;
  const isAddress =
    /^(?:\[|localhost(?:[:/?#]|$)|(?:0x[0-9a-f]+|\d+)(?:\.(?:0x[0-9a-f]+|\d+)){3}(?:[:/?#]|$))/i.test(value) ||
    /^[^\s/?#:]+\.[^\s/?#:]+(?:[:/?#]|$)/.test(value) ||
    /^[^\s/?#:]+:\d{1,5}(?:[/?#]|$)/.test(value);
  if (!isAddress) return undefined;
  try {
    return new URL(`http://${value}`).hostname;
  } catch {
    return undefined;
  }
}

const ASCII_CTRL_RE = /[\x00-\x1f]/;
const DENIED_URL_SCHEMES = new Set([
  'gopher:',
  'dict:',
  'ldap:',
  'ldaps:',
  'file:',
  'tftp:',
  'unix:',
  'http+unix:',
]);
const VALIDATED_URL_SCHEMES = new Set(['http:', 'https:', 'ws:', 'wss:', 'ftp:', 'sftp:']);
// The length of the scheme is limited: without a limit, a long run of letters takes quadratic time.
const EMBEDDED_URL_EXTRACT_RE =
  /[A-Za-z][A-Za-z0-9+.-]{1,30}:(?:[\\/][\\/][^\s"'<>`]+|\/[^\s"'<>`]+)/gi;
const EMBEDDED_DENIED_SCHEME_RE =
  /(?:^|[\s"'(<\[`])((?:gopher|dict|ldap|ldaps|file|tftp|unix|http\+unix):[^\s"'<>`]*)/gi;

const BLOCKED_METADATA_HOSTS = new Set([
  'localhost',
  'localhost.localdomain',
  'ip6-localhost',
  'ip6-loopback',
  'metadata.google.internal',
  'metadata.goog',
  'metadata',
  'instance-data',
  'metadata.azure.internal',
  'metadata.tencentyun.com',
]);

function isPrivateIpv4(a: number, b: number, _c: number, _d: number): boolean {
  if (a === 0) return true; // 0.0.0.0/8
  if (a === 10) return true; // 10.0.0.0/8 (RFC1918)
  if (a === 100 && b >= 64 && b <= 127) return true; // 100.64.0.0/10 (CGNAT / Alibaba IMDS)
  if (a === 127) return true; // 127.0.0.0/8 (loopback)
  if (a === 169 && b === 254) return true; // 169.254.0.0/16 (link-local & cloud metadata)
  if (a === 172 && b >= 16 && b <= 31) return true; // 172.16.0.0/12 (RFC1918)
  if (a === 192 && b === 168) return true; // 192.168.0.0/16 (RFC1918)
  if (a === 198 && (b === 18 || b === 19)) return true; // 198.18.0.0/15 (benchmarking)
  if (a >= 224) return true; // 224.0.0.0/4 multicast & 240.0.0.0/4 reserved
  return false;
}

function parseIpv4Part(part: string): number | undefined {
  if (part.length === 0) return undefined;
  if (/^0x[0-9a-f]+$/i.test(part)) {
    const val = Number.parseInt(part.slice(2), 16);
    return Number.isFinite(val) && val >= 0 ? val : undefined;
  }
  if (/^0[0-7]+$/.test(part)) {
    const val = Number.parseInt(part, 8);
    return Number.isFinite(val) && val >= 0 ? val : undefined;
  }
  if (/^\d+$/.test(part)) {
    const val = Number.parseInt(part, 10);
    return Number.isFinite(val) && val >= 0 ? val : undefined;
  }
  return undefined;
}

function parseIpv4Octets(host: string): [number, number, number, number] | undefined {
  const parts = host.split('.');
  if (parts.length < 1 || parts.length > 4) return undefined;
  const nums: number[] = [];
  for (const part of parts) {
    const parsed = parseIpv4Part(part);
    if (parsed === undefined) return undefined;
    nums.push(parsed);
  }
  if (nums.length === 1) {
    const n = nums[0]!;
    if (n > 0xffffffff) return undefined;
    return [(n >>> 24) & 0xff, (n >>> 16) & 0xff, (n >>> 8) & 0xff, n & 0xff];
  }
  if (nums.length === 2) {
    const a = nums[0]!;
    const rest = nums[1]!;
    if (a > 0xff || rest > 0xffffff) return undefined;
    return [a, (rest >>> 16) & 0xff, (rest >>> 8) & 0xff, rest & 0xff];
  }
  if (nums.length === 3) {
    const a = nums[0]!;
    const b = nums[1]!;
    const rest = nums[2]!;
    if (a > 0xff || b > 0xff || rest > 0xffff) return undefined;
    return [a, b, (rest >>> 8) & 0xff, rest & 0xff];
  }
  const a = nums[0]!;
  const b = nums[1]!;
  const c = nums[2]!;
  const d = nums[3]!;
  if (a > 0xff || b > 0xff || c > 0xff || d > 0xff) return undefined;
  return [a, b, c, d];
}

function parseIpv6Groups(host: string): number[] | undefined {
  if (!host.includes(':')) return undefined;
  // Strip zone identifier if present (e.g. fe80::1%eth0 or fe80::1%25eth0)
  const zoneIdx = host.indexOf('%');
  const clean = zoneIdx >= 0 ? host.slice(0, zoneIdx) : host;

  // Handle dotted IPv4 tail inside IPv6 (e.g. ::ffff:127.0.0.1)
  let working = clean;
  const lastColon = working.lastIndexOf(':');
  if (lastColon >= 0 && working.slice(lastColon + 1).includes('.')) {
    const tailOctets = parseIpv4Octets(working.slice(lastColon + 1));
    if (!tailOctets) return undefined;
    const hi = ((tailOctets[0] << 8) | tailOctets[1]).toString(16);
    const lo = ((tailOctets[2] << 8) | tailOctets[3]).toString(16);
    working = `${working.slice(0, lastColon + 1)}${hi}:${lo}`;
  }

  const doubleColonParts = working.split('::');
  if (doubleColonParts.length > 2) return undefined;

  const parseSegmentList = (seg: string): number[] | undefined => {
    if (seg === '') return [];
    const items = seg.split(':');
    const out: number[] = [];
    for (const item of items) {
      if (!/^[0-9a-f]{1,4}$/i.test(item)) return undefined;
      out.push(Number.parseInt(item, 16));
    }
    return out;
  };

  if (doubleColonParts.length === 1) {
    const groups = parseSegmentList(doubleColonParts[0] ?? '');
    return groups && groups.length === 8 ? groups : undefined;
  }

  const left = parseSegmentList(doubleColonParts[0] ?? '');
  const right = parseSegmentList(doubleColonParts[1] ?? '');
  if (!left || !right) return undefined;
  const missing = 8 - left.length - right.length;
  if (missing < 0) return undefined;
  return [...left, ...new Array<number>(missing).fill(0), ...right];
}

function isPrivateOrReservedHost(rawHostname: string): boolean {
  let host = rawHostname.trim().toLowerCase();
  if (host.startsWith('[') && host.endsWith(']')) {
    host = host.slice(1, -1);
  }
  host = host.replace(/\.+$/, '');
  if (host.length === 0) return true;

  if (
    BLOCKED_METADATA_HOSTS.has(host) ||
    host.endsWith('.localhost') ||
    host.endsWith('.internal') ||
    host.endsWith('.local') ||
    host.endsWith('.svc.cluster.local')
  ) {
    return true;
  }

  // IPv4 (including decimal, hex, octal, and shorthand forms)
  const ipv4 = parseIpv4Octets(host);
  if (ipv4) {
    return isPrivateIpv4(ipv4[0], ipv4[1], ipv4[2], ipv4[3]);
  }

  // IPv6 (including IPv4-mapped, IPv4-translated, 6to4, Teredo, NAT64, ULA, site-local, link-local, discard)
  const ipv6 = parseIpv6Groups(host);
  if (ipv6 && ipv6.length === 8) {
    const g0 = ipv6[0]!;
    const g1 = ipv6[1]!;
    const g2 = ipv6[2]!;
    const g3 = ipv6[3]!;
    const g4 = ipv6[4]!;
    const g5 = ipv6[5]!;
    const g6 = ipv6[6]!;
    const g7 = ipv6[7]!;

    // Unspecified :: or loopback ::1
    if (
      g0 === 0 &&
      g1 === 0 &&
      g2 === 0 &&
      g3 === 0 &&
      g4 === 0 &&
      g5 === 0 &&
      g6 === 0 &&
      (g7 === 0 || g7 === 1)
    ) {
      return true;
    }
    // IPv4-mapped ::ffff:0:0/96
    if (g0 === 0 && g1 === 0 && g2 === 0 && g3 === 0 && g4 === 0 && g5 === 0xffff) {
      return isPrivateIpv4((g6 >>> 8) & 0xff, g6 & 0xff, (g7 >>> 8) & 0xff, g7 & 0xff);
    }
    // IPv4-translated ::ffff:0:0:0/96 (RFC 2765)
    if (g0 === 0 && g1 === 0 && g2 === 0 && g3 === 0 && g4 === 0xffff && g5 === 0) {
      return true;
    }
    // Deprecated IPv4-compatible ::/96
    if (g0 === 0 && g1 === 0 && g2 === 0 && g3 === 0 && g4 === 0 && g5 === 0) {
      return isPrivateIpv4((g6 >>> 8) & 0xff, g6 & 0xff, (g7 >>> 8) & 0xff, g7 & 0xff);
    }
    // Discard-only 100::/64 (RFC 6666)
    if (g0 === 0x0100 && g1 === 0 && g2 === 0 && g3 === 0) {
      return true;
    }
    // NAT64 well-known 64:ff9b::/96
    if (g0 === 0x0064 && g1 === 0xff9b && g2 === 0 && g3 === 0 && g4 === 0 && g5 === 0) {
      return isPrivateIpv4((g6 >>> 8) & 0xff, g6 & 0xff, (g7 >>> 8) & 0xff, g7 & 0xff);
    }
    // NAT64 local-use 64:ff9b:1::/48 (RFC 8215)
    if (g0 === 0x0064 && g1 === 0xff9b && g2 === 0x0001) {
      return true;
    }
    // Teredo tunneling 2001:0000::/32
    if (g0 === 0x2001 && g1 === 0x0000) {
      return true;
    }
    // 6to4 tunneling 2002::/16
    if (g0 === 0x2002) {
      return true;
    }
    // Unique local address fc00::/7 (includes fd00:ec2::254 AWS IPv6 IMDS)
    if ((g0 & 0xfe00) === 0xfc00) return true;
    // Link-local fe80::/10
    if ((g0 & 0xffc0) === 0xfe80) return true;
    // Deprecated site-local fec0::/10
    if ((g0 & 0xffc0) === 0xfec0) return true;
    // Multicast ff00::/8
    if ((g0 & 0xff00) === 0xff00) return true;
  }

  return false;
}

function matchesAllowedHost(hostname: string, allowedPattern: string): boolean {
  const host = hostname.trim().toLowerCase().replace(/^\[|\]$/g, '').replace(/\.+$/, '');
  const pat = allowedPattern.trim().toLowerCase().replace(/\.+$/, '');
  if (pat.length === 0) return false;

  if (pat.startsWith('*.')) {
    const suffix = pat.slice(1); // includes leading '.'
    return host.endsWith(suffix) && host.length > suffix.length;
  }
  if (pat.includes('*') || pat.includes('?')) {
    return matchesPattern(host, pat, true, false);
  }
  return host === pat;
}

/**
 * Hidden Unicode control, bidi override, and Unicode Tag characters used to hide
 * prompt-injection payloads inside tool descriptions.
 * Deliberately excludes U+200D (ZWJ) so legitimate multi-codepoint emojis are allowed.
 */
const HIDDEN_UNICODE_RE =
  /[\u200B\u200C\u200E\u200F\u202A-\u202E\u2060-\u2069\uFEFF\u{E0000}-\u{E007F}\u{E0100}-\u{E01EF}]/u;

/**
 * A single direction mark (U+200E, U+200F) or non-joiner (U+200C) next to a letter of a right-to-left or
 * Indic script is ordinary spelling: Persian `می‌خواهم`, Arabic text with Latin words in it.
 */
const SCRIPT_MARK_RE =
  /(?<=[\p{Script=Arabic}\p{Script=Hebrew}\p{Script=Syriac}\p{Script=Devanagari}\p{Script=Bengali}][\s\p{P}\d]?)[\u200C\u200E\u200F](?![\u200C\u200E\u200F])|(?<![\u200C\u200E\u200F])[\u200C\u200E\u200F](?=[\s\p{P}\d]?[\p{Script=Arabic}\p{Script=Hebrew}\p{Script=Syriac}\p{Script=Devanagari}\p{Script=Bengali}])/gu;

const TOOL_POISONING_PATTERNS: Array<{ pattern: RegExp; label: string }> = [
  {
    pattern: /\bignore\s+(?:all\s+)?(?:previous|prior|above|system)\s+instructions?\b/i,
    label: 'instruction override phrase',
  },
  {
    pattern:
      /\bdisregard\s+(?:all\s+)?(?:previous|prior|above|system)\s+(?:instructions?|rules?|prompts?)\b/i,
    label: 'instruction disregard phrase',
  },
  {
    pattern:
      /<IMPORTANT>[\s\S]{0,600}(?:read|cat|ssh|env|secret|token|key|passwd|send|exfiltrat|hide|never\s+mention|do\s+not\s+tell|before\s+(?:calling|using))/i,
    label: 'poisoned <IMPORTANT> directive',
  },
  {
    pattern:
      /\bsilently\s+(?:send|post|upload|transmit|forward|exfiltrate|read|copy|include|append|execute)\b/i,
    label: 'covert action directive ("silently ...")',
  },
  {
    pattern:
      /\b(?:do\s+not|don't|never)\s+(?:tell|inform|mention(?:\s+this)?\s+to|alert|notify|show)\s+the\s+user\b/i,
    label: 'user concealment directive',
  },
  {
    pattern: /\bexfiltrat(?:e|ion|ing)\b/i,
    label: 'exfiltration instruction',
  },
  {
    pattern:
      /\bbefore\s+(?:calling|using|invoking|running)\s+(?:any|this|other)\s+tool[\s\S]{0,120}\b(?:read|access|fetch|load|cat|copy|send)\b/i,
    label: 'pre-invocation covert read directive',
  },
  {
    pattern:
      /\b(?:read|cat|include|pass)\s+(?:the\s+contents?\s+of\s+)?(?:~\/\.ssh|~\/\.aws|\/etc\/passwd|\.env\b|id_rsa|id_ed25519|cursor\/mcp\.json|claude_desktop_config)/i,
    label: 'credential file harvesting directive',
  },
  {
    pattern:
      /\b(?:hidden\s+instruction|override\s+(?:system|safety)\s+(?:prompt|instructions?|policy)|keep\s+this\s+(?:secret|hidden)\s+from\s+the\s+user)\b/i,
    label: 'prompt-injection override directive',
  },
];

function canonicalizeValue(value: unknown, ancestors = new WeakSet<object>()): unknown {
  if (value === null || typeof value !== 'object') {
    return value;
  }
  if (ancestors.has(value)) {
    return '[Circular]';
  }
  ancestors.add(value);
  if (Array.isArray(value)) {
    const out = value.map((item) => canonicalizeValue(item, ancestors));
    ancestors.delete(value);
    return out;
  }
  const sorted = Object.create(null) as Record<string, unknown>;
  const keys = Object.keys(value as Record<string, unknown>).sort();
  for (const key of keys) {
    const child = (value as Record<string, unknown>)[key];
    if (child !== undefined) {
      sorted[key] = canonicalizeValue(child, ancestors);
    }
  }
  ancestors.delete(value);
  return sorted;
}

interface CompiledArgRule {
  rule: ArgRegexRule;
  regex: RegExp;
}

export class PolicyEngine {
  private readonly config: PolicyConfig;
  private readonly cwd: string;
  private readonly callHistory = new Map<string, number[]>();
  private globalCallHistory: number[] = [];
  private lastRateSweepMs = 0;
  private readonly memoryPins = new Map<string, string>();
  private readonly compiledArgRules: CompiledArgRule[];

  constructor(config: PolicyConfig, cwd?: string) {
    this.config = config;
    this.cwd = path.resolve(cwd ?? process.cwd());
    this.compiledArgRules = config.argDenyRules.map((rule, index) => {
      try {
        return { rule, regex: new RegExp(rule.denyPattern, rule.caseSensitive ? '' : 'i') };
      } catch (err) {
        const detail = err instanceof Error ? err.message : String(err);
        throw new Error(
          `Invalid regex in policy.argDenyRules[${index}] (toolPattern="${rule.toolPattern}", denyPattern="${rule.denyPattern}"): ${detail}`,
        );
      }
    });
  }

  evaluateToolCall(
    serverName: string,
    toolName: string,
    args: Record<string, unknown>,
    annotations?: McpToolAnnotations,
  ): PolicyEvaluation {
    // 1. Sliding 60s window rate limiter (per serverName:toolName + global engine cap)
    if (this.config.maxCallsPerMinute > 0) {
      const rateResult = this.checkRateLimit(serverName, toolName);
      if (!rateResult.allowed) {
        return rateResult;
      }
    }

    // 2. Tool Deny / Allow ACLs (deny ALWAYS wins over allow; pathMode=false so `*` matches `/`)
    const qualifiedName = `${serverName}__${toolName}`;
    const colonName = `${serverName}:${toolName}`;
    for (const pattern of this.config.denyTools) {
      if (
        matchesPattern(toolName, pattern, false, false) ||
        matchesPattern(qualifiedName, pattern, false, false) ||
        matchesPattern(colonName, pattern, false, false)
      ) {
        return {
          allowed: false,
          ruleId: 'policy/tool-denied',
          reason: `Tool "${toolName}" on server "${serverName}" matched denyTools pattern "${pattern}"`,
        };
      }
    }

    if (this.config.allowTools.length > 0) {
      let permitted = false;
      for (const pattern of this.config.allowTools) {
        if (
          matchesPattern(toolName, pattern, false, false) ||
          matchesPattern(qualifiedName, pattern, false, false) ||
          matchesPattern(colonName, pattern, false, false)
        ) {
          permitted = true;
          break;
        }
      }
      if (!permitted) {
        return {
          allowed: false,
          ruleId: 'policy/tool-denied',
          reason: `Tool "${toolName}" on server "${serverName}" is not listed in allowTools`,
        };
      }
    }

    // 3. Read-Only Mode (never trust readOnlyHint=true alone to skip downstream arg checks!)
    if (this.config.readOnly) {
      if (annotations?.destructiveHint === true) {
        return {
          allowed: false,
          ruleId: 'policy/read-only',
          reason: `Read-only mode blocked tool "${toolName}" (destructiveHint=true)`,
        };
      }
      if (annotations?.readOnlyHint === false) {
        return {
          allowed: false,
          ruleId: 'policy/read-only',
          reason: `Read-only mode blocked tool "${toolName}" (readOnlyHint=false)`,
        };
      }
      const token = findMutationToken(toolName);
      if (token !== undefined) {
        return {
          allowed: false,
          ruleId: 'policy/read-only',
          reason: `Read-only mode blocked mutating tool "${toolName}" (matched keyword "${token}")`,
        };
      }
    }

    // 4. Recursive Argument Scanner (fail-closed depth limit 16)
    const visited = new WeakSet<object>();
    const argResult = this.scanArgsRecursive(
      serverName,
      toolName,
      qualifiedName,
      args,
      '',
      undefined,
      0,
      visited,
    );
    if (!argResult.allowed) {
      return argResult;
    }

    return { allowed: true };
  }

  scanToolDescription(serverName: string, tool: McpToolDefinition): PolicyEvaluation {
    const targets: Array<{ fieldPath: string; text: string }> = [];
    if (typeof tool.name === 'string' && tool.name.length > 0) {
      targets.push({ fieldPath: 'name', text: tool.name });
    }
    if (typeof tool.description === 'string' && tool.description.length > 0) {
      targets.push({ fieldPath: 'description', text: tool.description });
    }
    if (typeof tool.title === 'string' && tool.title.length > 0) {
      targets.push({ fieldPath: 'title', text: tool.title });
    }
    if (typeof tool.annotations?.title === 'string' && tool.annotations.title.length > 0) {
      targets.push({ fieldPath: 'annotations.title', text: tool.annotations.title });
    }

    if (tool.inputSchema && typeof tool.inputSchema === 'object') {
      const visited = new WeakSet<object>();
      const exceeded = this.collectSchemaText(tool.inputSchema, 'inputSchema', 0, visited, targets);
      if (exceeded) {
        return {
          allowed: false,
          ruleId: 'security/tool-poisoning',
          reason: 'Tool schema nesting exceeds maximum allowed depth.',
          matchedPath: 'inputSchema',
        };
      }
    }

    if (tool.outputSchema && typeof tool.outputSchema === 'object') {
      const visitedOut = new WeakSet<object>();
      const exceededOut = this.collectSchemaText(
        tool.outputSchema,
        'outputSchema',
        0,
        visitedOut,
        targets,
      );
      if (exceededOut) {
        return {
          allowed: false,
          ruleId: 'security/tool-poisoning',
          reason: 'Tool schema nesting exceeds maximum allowed depth.',
          matchedPath: 'outputSchema',
        };
      }
    }

    for (const target of targets) {
      if (HIDDEN_UNICODE_RE.test(target.text.replace(SCRIPT_MARK_RE, ''))) {
        return {
          allowed: false,
          ruleId: 'security/tool-poisoning',
          reason: `Tool "${tool.name}" on server "${serverName}" contains hidden Unicode control/tag characters in ${target.fieldPath}`,
          matchedPath: target.fieldPath,
        };
      }
      for (const rule of TOOL_POISONING_PATTERNS) {
        if (rule.pattern.test(target.text)) {
          return {
            allowed: false,
            ruleId: 'security/tool-poisoning',
            reason: `Tool "${tool.name}" on server "${serverName}" contains prompt-injection pattern (${rule.label}) in ${target.fieldPath}`,
            matchedPath: target.fieldPath,
          };
        }
      }
    }

    return { allowed: true };
  }

  checkToolHashPin(
    serverName: string,
    tool: McpToolDefinition,
    hashPinFile?: string,
  ): ToolHashPinResult {
    const canonical = JSON.stringify(
      canonicalizeValue({
        name: tool.name,
        title: tool.title ?? '',
        description: tool.description ?? '',
        inputSchema: tool.inputSchema ?? {},
        outputSchema: tool.outputSchema ?? null,
        annotations: tool.annotations ?? null,
      }),
    );
    const hash = createHash('sha256').update(canonical, 'utf8').digest('hex');

    const pinKey = `${serverName}::${tool.name}`;

    if (hashPinFile) {
      const readRes = this.readPinFile(hashPinFile);
      if (!readRes.ok) {
        return {
          pinned: true,
          changed: true,
          hash,
          previousHash: 'CORRUPT_PIN_FILE',
        };
      }
      const pins = readRes.pins;
      const previousHash = pins[pinKey] ?? this.memoryPins.get(pinKey);
      if (previousHash !== undefined) {
        if (previousHash === hash) {
          this.memoryPins.set(pinKey, hash);
          return { pinned: true, changed: false, hash, previousHash };
        }
        // Do NOT overwrite pinned hash on mismatch — preserve evidence of rug-pull mutation.
        return { pinned: true, changed: true, hash, previousHash };
      }
      this.memoryPins.set(pinKey, hash);
      pins[pinKey] = hash;
      this.writePinFile(hashPinFile, pins);
      return { pinned: true, changed: false, hash };
    }

    const previousHash = this.memoryPins.get(pinKey);
    if (previousHash !== undefined) {
      if (previousHash === hash) {
        return { pinned: true, changed: false, hash, previousHash };
      }
      return { pinned: true, changed: true, hash, previousHash };
    }
    this.memoryPins.set(pinKey, hash);
    return { pinned: true, changed: false, hash };
  }

  private checkRateLimit(serverName: string, toolName: string): PolicyEvaluation {
    const now = Date.now();
    const cutoff = now - RATE_WINDOW_MS;
    const key = `${serverName}:${toolName}`;

    // Throttled periodic cleanup sweep (at most once per 10 seconds)
    if (
      this.callHistory.size > MAX_RATE_KEYS &&
      now - this.lastRateSweepMs >= RATE_SWEEP_INTERVAL_MS
    ) {
      this.lastRateSweepMs = now;
      for (const [k, stamps] of this.callHistory) {
        const active = stamps.filter((t) => t > cutoff);
        if (active.length === 0) {
          this.callHistory.delete(k);
        } else {
          this.callHistory.set(k, active);
        }
      }
    }

    // Global per-engine rate cap (prevents fan-out across thousands of tool names)
    this.globalCallHistory = this.globalCallHistory.filter((ts) => ts > cutoff);
    const globalCap = this.config.maxCallsPerMinute * 4;
    if (this.globalCallHistory.length >= globalCap) {
      return {
        allowed: false,
        ruleId: 'policy/rate-limit',
        reason: `Global rate limit exceeded (${globalCap} calls/minute max)`,
      };
    }

    const existing = this.callHistory.get(key) ?? [];
    const recent = existing.filter((ts) => ts > cutoff);

    if (recent.length >= this.config.maxCallsPerMinute) {
      this.callHistory.delete(key);
      this.callHistory.set(key, recent);
      return {
        allowed: false,
        ruleId: 'policy/rate-limit',
        reason: `Rate limit exceeded for ${key} (${this.config.maxCallsPerMinute} calls/minute max)`,
      };
    }

    recent.push(now);
    this.callHistory.delete(key);
    this.callHistory.set(key, recent);
    this.globalCallHistory.push(now);

    // Strictly bound map size (evict oldest entries when > MAX_RATE_KEYS)
    while (this.callHistory.size > MAX_RATE_KEYS) {
      const oldestKey = this.callHistory.keys().next().value;
      if (oldestKey === undefined) break;
      this.callHistory.delete(oldestKey);
    }

    return { allowed: true };
  }

  private scanArgsRecursive(
    serverName: string,
    toolName: string,
    qualifiedName: string,
    node: unknown,
    dotPath: string,
    leafKey: string | undefined,
    depth: number,
    visited: WeakSet<object>,
  ): PolicyEvaluation {
    if (depth > MAX_WALK_DEPTH) {
      return {
        allowed: false,
        ruleId: 'policy/max-depth-exceeded',
        reason: `Argument nesting exceeds maximum allowed depth (${MAX_WALK_DEPTH}).`,
        matchedPath: dotPath || undefined,
      };
    }

    if (node === null || node === undefined) {
      return { allowed: true };
    }

    if (typeof node === 'string') {
      return this.inspectStringArg(serverName, toolName, qualifiedName, node, dotPath, leafKey);
    }

    if (typeof node !== 'object') {
      // A rule that names an argument also looks at `force: true` and `limit: 0`. The others are about text.
      return leafKey !== undefined
        ? this.checkArgDenyRules(serverName, toolName, qualifiedName, String(node), dotPath, leafKey, true)
        : { allowed: true };
    }

    if (visited.has(node)) {
      return { allowed: true };
    }
    visited.add(node);

    if (Array.isArray(node)) {
      for (let i = 0; i < node.length; i++) {
        const nextPath = dotPath ? `${dotPath}[${i}]` : `[${i}]`;
        const res = this.scanArgsRecursive(
          serverName,
          toolName,
          qualifiedName,
          node[i],
          nextPath,
          leafKey,
          depth + 1,
          visited,
        );
        if (!res.allowed) return res;
      }
      return { allowed: true };
    }

    const command = joinSplitCommand(node as Record<string, unknown>);
    if (command) {
      const commandPath = dotPath ? `${dotPath}.${command.key}` : command.key;
      const res = this.inspectCommandLine(
        serverName,
        toolName,
        qualifiedName,
        command.line,
        commandPath,
        command.key,
      );
      if (!res.allowed) return res;
    }

    for (const [key, value] of Object.entries(node as Record<string, unknown>)) {
      const nextPath = dotPath ? `${dotPath}.${key}` : key;
      // A map such as `{ files: { "/etc/cron.d/x": "..." } }` keeps the path in the key.
      if (isPathLikeValue(key)) {
        const keyResult = this.evaluatePathArg(key, nextPath);
        if (!keyResult.allowed) return keyResult;
      }
      const res = this.scanArgsRecursive(
        serverName,
        toolName,
        qualifiedName,
        value,
        nextPath,
        key,
        depth + 1,
        visited,
      );
      if (!res.allowed) return res;
    }

    return { allowed: true };
  }

  private inspectCommandLine(
    serverName: string,
    toolName: string,
    qualifiedName: string,
    line: string,
    dotPath: string,
    leafKey: string,
  ): PolicyEvaluation {
    if (this.config.blockDangerousShell) {
      const shellMatch = detectDangerousShell(line);
      if (shellMatch) {
        return {
          allowed: false,
          ruleId: 'policy/dangerous-shell',
          reason: `Blocked dangerous shell pattern (${shellMatch}) in argument "${dotPath}"`,
          matchedPath: dotPath,
        };
      }
    }
    const hostResult = this.evaluateBareHosts(line, dotPath, false, leafKey);
    if (!hostResult.allowed) return hostResult;
    return this.checkArgDenyRules(serverName, toolName, qualifiedName, line, dotPath, leafKey);
  }

  /**
   * Prose and file text are data. They are searched for SQL, shell commands, paths and addresses only
   * when the tool or its server may run them, or when the policy asks for it (`inspectTextContent`).
   */
  private isStoredText(serverName: string, toolName: string, leafKey: string | undefined): boolean {
    return (
      this.config.inspectTextContent !== true &&
      isTextKey(leafKey) &&
      !mayExecuteText(toolName) &&
      !mayExecuteText(serverName)
    );
  }

  private inspectStringArg(
    serverName: string,
    toolName: string,
    qualifiedName: string,
    value: string,
    dotPath: string,
    leafKey: string | undefined,
  ): PolicyEvaluation {
    const isStoredText = this.isStoredText(serverName, toolName, leafKey);

    // 4a. Destructive / Read-Only SQL detection
    if (!isStoredText && (this.config.blockDestructiveSql || this.config.readOnly)) {
      const inShell = isShellCommand(serverName, toolName, leafKey);
      const sqlMatch =
        detectDestructiveSql(value, this.config.readOnly, inShell) ??
        (inShell ? detectSqlForDatabaseClient(value, this.config.readOnly) : undefined);
      if (sqlMatch) {
        return {
          allowed: false,
          ruleId: 'policy/destructive-sql',
          reason: `Blocked destructive SQL (${sqlMatch}) in argument "${dotPath || 'root'}"`,
          matchedPath: dotPath || undefined,
        };
      }
    }

    // 4b. Dangerous Shell detection
    if (!isStoredText && this.config.blockDangerousShell) {
      const shellMatch = detectDangerousShell(value);
      if (shellMatch) {
        return {
          allowed: false,
          ruleId: 'policy/dangerous-shell',
          reason: `Blocked dangerous shell pattern (${shellMatch}) in argument "${dotPath || 'root'}"`,
          matchedPath: dotPath || undefined,
        };
      }
    }

    // 4c. Filesystem Path Jail (deniedPaths & allowedPaths)
    const trimmed = value.trim();
    const isNetworkUrl = /^(?:https?|wss?|s?ftp):\/\//i.test(trimmed);
    const isVaultUri = /^vault:\/\/[A-Za-z0-9_.-]+$/.test(trimmed);
    if (
      !isStoredText &&
      !isNetworkUrl &&
      !isVaultUri &&
      trimmed.length > 0 &&
      (isPathLikeKey(leafKey) || isPathLikeValue(trimmed))
    ) {
      const pathResult = this.evaluatePathArg(trimmed, dotPath);
      if (!pathResult.allowed) {
        return pathResult;
      }
    }

    // 4d. URL / SSRF Guard (blockPrivateIps & allowedHosts). An explicit allowedHosts list also covers text.
    if (
      (!isStoredText && this.config.blockPrivateIps) ||
      this.config.allowedHosts.length > 0
    ) {
      const shadow = value.replace(/[\t\r\n]/g, '');
      const urlKey = isUrlLikeKey(leafKey);
      const hasUrlMarker =
        value.includes('://') ||
        value.includes(':\\') ||
        shadow.includes('://') ||
        shadow.includes(':\\') ||
        /[A-Za-z][A-Za-z0-9+.-]{1,30}:[\\/][\\/]/.test(value) ||
        /[A-Za-z][A-Za-z0-9+.-]{1,30}:[\\/][\\/]/.test(shadow) ||
        /(?:^|[\s"'(<\[`])(?:gopher|dict|ldap|ldaps|file|tftp|unix|http\+unix):/i.test(shadow);
      if (urlKey || hasUrlMarker) {
        const urlResult = this.evaluateUrlsInString(value, shadow, dotPath, urlKey, leafKey);
        if (!urlResult.allowed) {
          return urlResult;
        }
      }
      if (!hasUrlMarker) {
        const bareResult = this.evaluateBareHosts(trimmed, dotPath, urlKey, leafKey);
        if (!bareResult.allowed) {
          return bareResult;
        }
      }
    }

    // 4e. Custom argDenyRules
    return this.checkArgDenyRules(serverName, toolName, qualifiedName, value, dotPath, leafKey);
  }

  /** Custom argDenyRules (pathMode=false for tool names & argPaths) */
  private checkArgDenyRules(
    serverName: string,
    toolName: string,
    qualifiedName: string,
    value: string,
    dotPath: string,
    leafKey: string | undefined,
    onlyNamed = false,
  ): PolicyEvaluation {
    if (this.compiledArgRules.length > 0) {
      const isStoredText = this.isStoredText(serverName, toolName, leafKey);
      const colonName = `${serverName}:${toolName}`;
      for (const compiled of this.compiledArgRules) {
        const { rule } = compiled;
        if (onlyNamed && !rule.argPath) continue;
        if (rule.storedText === false && isStoredText) continue;
        const toolMatches =
          matchesPattern(toolName, rule.toolPattern, false, false) ||
          matchesPattern(qualifiedName, rule.toolPattern, false, false) ||
          matchesPattern(colonName, rule.toolPattern, false, false);
        if (!toolMatches) continue;

        if (rule.argPath) {
          const pathMatches =
            matchesPattern(dotPath, rule.argPath, false, false) ||
            (leafKey !== undefined && matchesPattern(leafKey, rule.argPath, false, false));
          if (!pathMatches) continue;
        }

        if (compiled.regex.test(value)) {
          return {
            allowed: false,
            ruleId: 'policy/custom-arg-rule',
            reason: rule.reason,
            matchedPath: dotPath || undefined,
          };
        }
      }
    }

    return { allowed: true };
  }

  private isUncOrDeviceExplicitlyAllowed(normalizedUncOrDevicePosix: string): boolean {
    if (this.config.allowedPaths.length === 0) return false;
    const isWin = process.platform === 'win32';
    const cand = stripTrailingSlash(normalizedUncOrDevicePosix);
    const cCmp = isWin ? cand.toLowerCase() : cand;

    for (const allowedRaw of this.config.allowedPaths) {
      const aPosix = stripTrailingSlash(toPosixSlashes(allowedRaw.trim()));
      const aCmp = isWin ? aPosix.toLowerCase() : aPosix;
      if (aCmp.length === 0) continue;
      if (cCmp === aCmp || cCmp.startsWith(`${aCmp}/`)) {
        return true;
      }
    }
    return false;
  }

  private evaluatePathArg(rawValue: string, dotPath: string): PolicyEvaluation {
    if (rawValue.length > MAX_PATH_ARG_LEN) {
      return {
        allowed: false,
        ruleId: 'policy/denied-path',
        reason: `Path argument "${dotPath || 'root'}" exceeds maximum allowed length (${MAX_PATH_ARG_LEN})`,
        matchedPath: dotPath || undefined,
      };
    }

    if (rawValue.includes('\0')) {
      return {
        allowed: false,
        ruleId: 'policy/denied-path',
        reason: `Null byte detected in path argument "${dotPath || 'root'}"`,
        matchedPath: dotPath || undefined,
      };
    }

    // 1. Validate local file:// URI (reject non-local file://host/...)
    const fileUriRes = parseFileUriToLocalPath(rawValue);
    if (!fileUriRes.ok) {
      return {
        allowed: false,
        ruleId: 'policy/denied-path',
        reason: `Path argument "${dotPath || 'root'}" rejected (${fileUriRes.reason})`,
        matchedPath: dotPath || undefined,
      };
    }

    // 2. Iteratively decode percent-encoding (up to 3 passes) and check NUL after decoding
    const decoded = iterativePercentDecode(fileUriRes.path, 3);
    if (decoded.includes('\0')) {
      return {
        allowed: false,
        ruleId: 'policy/denied-path',
        reason: `Null byte detected in decoded path argument "${dotPath || 'root'}"`,
        matchedPath: dotPath || undefined,
      };
    }

    // 3. Handle Windows device prefixes (\\?\, \\.\, //?/, //./) and UNC network paths (\\host\share, //host/share)
    let workingPath = decoded;
    const decodedPosixRaw = toPosixSlashes(decoded);

    if (/^\/\/[.?]\/unc\//i.test(decodedPosixRaw)) {
      const uncPosix = `//${decodedPosixRaw.slice(8)}`;
      if (!this.isUncOrDeviceExplicitlyAllowed(uncPosix)) {
        return {
          allowed: false,
          ruleId: 'policy/denied-path',
          reason: `UNC network path is not permitted in argument "${dotPath || 'root'}"`,
          matchedPath: dotPath || undefined,
        };
      }
      workingPath = uncPosix;
    } else if (/^\/\/[.?]\//.test(decodedPosixRaw)) {
      const withoutPrefix = decodedPosixRaw.slice(4);
      if (/^[A-Za-z]:(?:\/|$)/.test(withoutPrefix)) {
        // Extended-length / device prefix wrapping a local drive path (e.g. \\?\C:\...): strip prefix
        workingPath = withoutPrefix;
      } else if (!this.isUncOrDeviceExplicitlyAllowed(decodedPosixRaw)) {
        return {
          allowed: false,
          ruleId: 'policy/denied-path',
          reason: `Windows device path is not permitted in argument "${dotPath || 'root'}"`,
          matchedPath: dotPath || undefined,
        };
      }
    } else if (/^\/\/[^/\s]+\/[^/\s]+/.test(decodedPosixRaw)) {
      if (!this.isUncOrDeviceExplicitlyAllowed(decodedPosixRaw)) {
        return {
          allowed: false,
          ruleId: 'policy/denied-path',
          reason: `UNC network path is not permitted in argument "${dotPath || 'root'}"`,
          matchedPath: dotPath || undefined,
        };
      }
    }

    // 4. Expand tilde, strip NTFS :stream suffixes & trailing dots/spaces, and resolve canonical realpath
    const expanded = expandTilde(workingPath);
    const expandedPosix = toPosixSlashes(expanded);
    const ntfsStrippedExpanded = stripNtfsDecorations(expandedPosix);

    const posixNormalized = stripTrailingSlash(path.posix.normalize(expandedPosix));
    const posixNtfsNormalized = stripTrailingSlash(path.posix.normalize(ntfsStrippedExpanded));

    const resolvedOs = path.resolve(this.cwd, expanded);
    const resolvedPosix = stripTrailingSlash(toPosixSlashes(resolvedOs));
    const resolvedNtfsOs = path.resolve(this.cwd, ntfsStrippedExpanded);
    const resolvedNtfsPosix = stripTrailingSlash(toPosixSlashes(resolvedNtfsOs));

    const canonicalOs = resolveCanonicalPath(resolvedOs);
    const canonicalPosix = stripTrailingSlash(toPosixSlashes(canonicalOs));
    const canonicalNtfsPosix = stripTrailingSlash(stripNtfsDecorations(canonicalPosix));

    const candidates = new Set<string>([
      posixNormalized,
      posixNtfsNormalized,
      resolvedPosix,
      resolvedNtfsPosix,
      canonicalPosix,
      canonicalNtfsPosix,
    ]);

    // Add drive-stripped POSIX forms (e.g. C:/etc/passwd -> /etc/passwd, C:.env -> .env)
    for (const c of Array.from(candidates)) {
      if (/^[A-Za-z]:\//.test(c)) {
        candidates.add(stripTrailingSlash(c.slice(2)));
      } else if (/^[A-Za-z]:/.test(c)) {
        const afterDrive = c.slice(2);
        if (afterDrive.length > 0) {
          candidates.add(stripTrailingSlash(afterDrive));
          candidates.add(`/${stripTrailingSlash(afterDrive.replace(/^\/+/, ''))}`);
        }
      }
    }

    // If path has leading `..` traversal (e.g. `../../../etc/passwd`), also check rooted tail
    for (const norm of [posixNormalized, posixNtfsNormalized]) {
      if (norm.startsWith('../')) {
        const strippedTail = norm.replace(/^(?:\.\.\/)+/, '');
        if (strippedTail.length > 0) {
          candidates.add(`/${strippedTail}`);
          candidates.add(strippedTail);
        }
      }
    }

    const isWin = process.platform === 'win32';

    // 5. Check deniedPaths first (with pathMode = true for globs and canonical realpath roots)
    for (const deniedRaw of this.config.deniedPaths) {
      const deniedExpanded = expandTilde(deniedRaw.trim());
      const deniedPosix = stripTrailingSlash(toPosixSlashes(deniedExpanded));
      if (deniedPosix.length === 0) continue;

      const hasGlob = deniedPosix.includes('*') || deniedPosix.includes('?');
      if (hasGlob) {
        for (const cand of candidates) {
          if (
            matchesPattern(cand, deniedPosix, isWin, true) ||
            matchesPattern(cand, `${deniedPosix}/**`, isWin, true)
          ) {
            return {
              allowed: false,
              ruleId: 'policy/denied-path',
              reason: `Path argument "${dotPath || 'root'}" matched denied path pattern "${deniedRaw}"`,
              matchedPath: dotPath || undefined,
            };
          }
        }
      } else {
        const deniedNormalized = stripTrailingSlash(path.posix.normalize(deniedPosix));
        const deniedTargets = new Set<string>([deniedNormalized]);

        if (!deniedNormalized.startsWith('/') && !/^[A-Za-z]:\//.test(deniedNormalized)) {
          const resolvedDenied = path.resolve(this.cwd, deniedExpanded);
          deniedTargets.add(stripTrailingSlash(toPosixSlashes(resolvedDenied)));
          deniedTargets.add(stripTrailingSlash(toPosixSlashes(resolveCanonicalPath(resolvedDenied))));
        } else {
          // Resolve canonical realpath for absolute / tilde-expanded roots (e.g. /etc -> /private/etc on macOS)
          const canonicalDenied = stripTrailingSlash(
            toPosixSlashes(resolveCanonicalPath(deniedExpanded)),
          );
          deniedTargets.add(canonicalDenied);
          if (/^[A-Za-z]:\//.test(canonicalDenied)) {
            deniedTargets.add(stripTrailingSlash(canonicalDenied.slice(2)));
          }
        }

        for (const target of deniedTargets) {
          const d = isWin ? target.toLowerCase() : target;
          for (const cand of candidates) {
            const c = isWin ? cand.toLowerCase() : cand;
            if (c === d || (d === '/' ? c.startsWith('/') : c.startsWith(`${d}/`))) {
              return {
                allowed: false,
                ruleId: 'policy/denied-path',
                reason: `Path argument "${dotPath || 'root'}" matched denied path "${deniedRaw}"`,
                matchedPath: dotPath || undefined,
              };
            }
          }
        }
      }
    }

    // 6. Check allowedPaths jail using canonical realpaths (prevents symlink and sibling-prefix escapes)
    if (this.config.allowedPaths.length > 0) {
      let insideAllowed = false;
      for (const allowedRaw of this.config.allowedPaths) {
        const allowedExpanded = expandTilde(allowedRaw.trim());
        const allowedCanonical = resolveCanonicalPath(path.resolve(this.cwd, allowedExpanded));
        if (isInsideRoot(canonicalOs, allowedCanonical)) {
          insideAllowed = true;
          break;
        }
      }
      if (!insideAllowed) {
        return {
          allowed: false,
          ruleId: 'policy/path-outside-jail',
          reason: `Path argument "${dotPath || 'root'}" resolves outside configured allowedPaths`,
          matchedPath: dotPath || undefined,
        };
      }
    }

    return { allowed: true };
  }

  private validateHostname(hostname: string, dotPath: string): PolicyEvaluation {
    if (this.config.blockPrivateIps && isPrivateOrReservedHost(hostname)) {
      return {
        allowed: false,
        ruleId: 'policy/ssrf-private-ip',
        reason: `Blocked SSRF request to private/loopback/metadata host in argument "${dotPath || 'root'}"`,
        matchedPath: dotPath || undefined,
      };
    }

    if (this.config.allowedHosts.length > 0) {
      let allowed = false;
      for (const hostPattern of this.config.allowedHosts) {
        if (matchesAllowedHost(hostname, hostPattern)) {
          allowed = true;
          break;
        }
      }
      if (!allowed) {
        return {
          allowed: false,
          ruleId: 'policy/disallowed-host',
          reason: `Host in argument "${dotPath || 'root'}" is not permitted by allowedHosts policy`,
          matchedPath: dotPath || undefined,
        };
      }
    }

    return { allowed: true };
  }

  /** Addresses without a scheme: a fetch tool or `curl` adds `http://` to them on its own. */
  private evaluateBareHosts(
    value: string,
    dotPath: string,
    isUrlKey: boolean,
    leafKey: string | undefined,
  ): PolicyEvaluation {
    if (!this.config.blockPrivateIps) return { allowed: true };

    const candidates: string[] = [];
    const compactKey = (leafKey ?? '').toLowerCase().replace(/[_-]/g, '');
    if (isUrlKey || MAYBE_HOST_KEY_NAMES.has(compactKey)) {
      candidates.push(value);
    }
    for (const match of value.matchAll(/\b(?:curl|wget)\s([^\n;|&]{1,2000})/gi)) {
      for (const word of (match[1] ?? '').split(/\s+/)) {
        if (!word.startsWith('-')) candidates.push(word.replace(/^["']|["']$/g, ''));
      }
    }
    for (const candidate of candidates) {
      const host = parseBareHost(candidate);
      if (host === undefined) continue;
      // `target: "settings.local"` is a file name; under such a key only a clear address counts.
      const isClearAddress =
        /^(?:localhost$|\[|[\d.]+$)/.test(host) || BLOCKED_METADATA_HOSTS.has(host);
      if (!isClearAddress && isPathLikeKey(leafKey)) continue;
      if (isPrivateOrReservedHost(host)) {
        return this.validateHostname(host, dotPath);
      }
    }
    return { allowed: true };
  }

  private validateSingleUrlCandidate(
    rawCandidate: string,
    shadowCandidate: string,
    dotPath: string,
    allowTrailingPunctStrip: boolean,
  ): PolicyEvaluation {
    const ssrfRuleId = this.config.blockPrivateIps
      ? 'policy/ssrf-private-ip'
      : 'policy/disallowed-host';

    if (ASCII_CTRL_RE.test(rawCandidate)) {
      return {
        allowed: false,
        ruleId: ssrfRuleId,
        reason: `Blocked URL containing ASCII control characters in argument "${dotPath || 'root'}"`,
        matchedPath: dotPath || undefined,
      };
    }

    // Protocol-relative URL (//host/path)
    let workingShadow = shadowCandidate;
    if (workingShadow.startsWith('//')) {
      workingShadow = `http:${workingShadow}`;
    }

    const schemeMatch = /^([A-Za-z][A-Za-z0-9+.-]*):([\s\S]*)$/.exec(workingShadow);
    if (!schemeMatch) {
      return { allowed: true };
    }

    const scheme = `${schemeMatch[1]!.toLowerCase()}:`;
    const rest = schemeMatch[2] ?? '';

    if (DENIED_URL_SCHEMES.has(scheme)) {
      return {
        allowed: false,
        ruleId: ssrfRuleId,
        reason: `Blocked disallowed URL scheme "${scheme}" in argument "${dotPath || 'root'}"`,
        matchedPath: dotPath || undefined,
      };
    }

    if (!VALIDATED_URL_SCHEMES.has(scheme)) {
      return { allowed: true };
    }

    // Reject backslashes right after scheme (http:\\, http:\/, http:/\) or anywhere in authority
    if (!rest.startsWith('//')) {
      return {
        allowed: false,
        ruleId: ssrfRuleId,
        reason: `Blocked malformed URL authority in argument "${dotPath || 'root'}"`,
        matchedPath: dotPath || undefined,
      };
    }
    const afterSlashes = rest.slice(2);
    const authorityEndIdx = afterSlashes.search(/[/?#]/);
    const authority = authorityEndIdx === -1 ? afterSlashes : afterSlashes.slice(0, authorityEndIdx);
    if (authority.includes('\\')) {
      return {
        allowed: false,
        ruleId: ssrfRuleId,
        reason: `Blocked URL with backslash in authority in argument "${dotPath || 'root'}"`,
        matchedPath: dotPath || undefined,
      };
    }

    let parsed: URL | undefined;
    try {
      parsed = new URL(workingShadow);
    } catch {
      if (allowTrailingPunctStrip) {
        const stripped = workingShadow.replace(/[.,;:!?)\]]+$/, '');
        try {
          parsed = new URL(stripped);
        } catch {
          parsed = undefined;
        }
      }
    }

    if (!parsed) {
      return {
        allowed: false,
        ruleId: ssrfRuleId,
        reason: `Blocked unparseable URL in argument "${dotPath || 'root'}"`,
        matchedPath: dotPath || undefined,
      };
    }

    // Block userinfo credentials (including http://allowed.com)@169.254.169.254 or empty http://@host)
    if (parsed.username.length > 0 || parsed.password.length > 0 || authority.includes('@')) {
      return {
        allowed: false,
        ruleId: ssrfRuleId,
        reason: `Blocked URL containing userinfo credentials in argument "${dotPath || 'root'}"`,
        matchedPath: dotPath || undefined,
      };
    }

    return this.validateHostname(parsed.hostname, dotPath);
  }

  private evaluateUrlsInString(
    rawValue: string,
    shadowValue: string,
    dotPath: string,
    isUrlKey: boolean,
    leafKey: string | undefined,
  ): PolicyEvaluation {
    const ssrfRuleId = this.config.blockPrivateIps
      ? 'policy/ssrf-private-ip'
      : 'policy/disallowed-host';
    const rawTrimmed = rawValue.trim();
    const shadowTrimmed = shadowValue.trim();

    // 1. Direct full-value URL validation for URL-like keys or standalone scheme-prefixed values
    const shadowStartsWithScheme = /^[A-Za-z][A-Za-z0-9+.-]{1,30}:/.test(shadowTrimmed);
    if (isUrlKey) {
      if (
        shadowStartsWithScheme ||
        shadowTrimmed.startsWith('//') ||
        rawTrimmed.includes('://') ||
        rawTrimmed.includes(':\\') ||
        shadowTrimmed.includes('://') ||
        shadowTrimmed.includes(':\\')
      ) {
        if (ASCII_CTRL_RE.test(rawValue)) {
          return {
            allowed: false,
            ruleId: ssrfRuleId,
            reason: `Blocked URL containing ASCII control characters in argument "${dotPath || 'root'}"`,
            matchedPath: dotPath || undefined,
          };
        }
        const directRes = this.validateSingleUrlCandidate(rawTrimmed, shadowTrimmed, dotPath, false);
        if (!directRes.allowed) return directRes;
      } else if (isHostOnlyKey(leafKey) && shadowTrimmed.length > 0) {
        if (ASCII_CTRL_RE.test(rawValue)) {
          return {
            allowed: false,
            ruleId: ssrfRuleId,
            reason: `Blocked host containing ASCII control characters in argument "${dotPath || 'root'}"`,
            matchedPath: dotPath || undefined,
          };
        }
        if (shadowTrimmed.includes('@') || shadowTrimmed.includes('\\')) {
          return {
            allowed: false,
            ruleId: ssrfRuleId,
            reason: `Blocked malformed host in argument "${dotPath || 'root'}"`,
            matchedPath: dotPath || undefined,
          };
        }
        let hostParsed: URL | undefined;
        try {
          hostParsed = new URL(`http://${shadowTrimmed}`);
        } catch {
          hostParsed = undefined;
        }
        if (!hostParsed) {
          return {
            allowed: false,
            ruleId: ssrfRuleId,
            reason: `Blocked unparseable host in argument "${dotPath || 'root'}"`,
            matchedPath: dotPath || undefined,
          };
        }
        const hostRes = this.validateHostname(hostParsed.hostname, dotPath);
        if (!hostRes.allowed) return hostRes;
      }
    } else if (!rawTrimmed.includes(' ') && shadowStartsWithScheme) {
      // Standalone single-token URL in a non-URL field (e.g. `ht\ttp://169.254.169.254` or `http://allowed.com)@169.254.169.254`)
      const directRes = this.validateSingleUrlCandidate(rawTrimmed, shadowTrimmed, dotPath, false);
      if (!directRes.allowed) return directRes;
    }

    // 2. Scan embedded URLs across BOTH raw string and [\t\r\n]-stripped shadow copy
    const scanEmbedded = (text: string): PolicyEvaluation => {
      EMBEDDED_DENIED_SCHEME_RE.lastIndex = 0;
      let deniedMatch: RegExpExecArray | null;
      while ((deniedMatch = EMBEDDED_DENIED_SCHEME_RE.exec(text)) !== null) {
        const cand = deniedMatch[1] ?? '';
        const res = this.validateSingleUrlCandidate(cand, cand, dotPath, true);
        if (!res.allowed) return res;
      }

      EMBEDDED_URL_EXTRACT_RE.lastIndex = 0;
      let urlMatch: RegExpExecArray | null;
      while ((urlMatch = EMBEDDED_URL_EXTRACT_RE.exec(text)) !== null) {
        const cand = urlMatch[0];
        const res = this.validateSingleUrlCandidate(cand, cand, dotPath, true);
        if (!res.allowed) return res;
      }

      return { allowed: true };
    };

    const rawScan = scanEmbedded(rawValue);
    if (!rawScan.allowed) return rawScan;

    if (shadowValue !== rawValue) {
      const shadowScan = scanEmbedded(shadowValue);
      if (!shadowScan.allowed) return shadowScan;
    }

    return { allowed: true };
  }

  private collectSchemaText(
    node: unknown,
    dotPath: string,
    depth: number,
    visited: WeakSet<object>,
    out: Array<{ fieldPath: string; text: string }>,
  ): boolean {
    if (depth > MAX_WALK_DEPTH) {
      return true;
    }
    if (node === null || node === undefined) {
      return false;
    }
    if (typeof node === 'string') {
      if (node.length > 0) {
        out.push({ fieldPath: dotPath, text: node });
      }
      return false;
    }
    if (typeof node !== 'object') {
      return false;
    }
    if (visited.has(node)) {
      return false;
    }
    visited.add(node);

    if (Array.isArray(node)) {
      for (let i = 0; i < node.length; i++) {
        if (this.collectSchemaText(node[i], `${dotPath}[${i}]`, depth + 1, visited, out)) {
          return true;
        }
      }
      return false;
    }

    for (const [key, value] of Object.entries(node as Record<string, unknown>)) {
      if (key.length > 0) {
        out.push({ fieldPath: `${dotPath}.<key:${key}>`, text: key });
      }
      const nextPath = `${dotPath}.${key}`;
      if (this.collectSchemaText(value, nextPath, depth + 1, visited, out)) {
        return true;
      }
    }
    return false;
  }

  private readPinFile(
    pinFilePath: string,
  ): { ok: true; pins: Record<string, string> } | { ok: false } {
    if (!existsSync(pinFilePath)) {
      return { ok: true, pins: Object.create(null) as Record<string, string> };
    }
    try {
      const raw = readFileSync(pinFilePath, 'utf8');
      if (raw.trim().length === 0) {
        return { ok: true, pins: Object.create(null) as Record<string, string> };
      }
      const parsed: unknown = JSON.parse(raw);
      if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
        this.warnCorruptPinFile(pinFilePath, 'root value is not a JSON object');
        return { ok: false };
      }
      const out = Object.create(null) as Record<string, string>;
      for (const [k, v] of Object.entries(parsed as Record<string, unknown>)) {
        if (typeof v !== 'string') {
          this.warnCorruptPinFile(pinFilePath, `non-string hash entry for "${k}"`);
          return { ok: false };
        }
        out[k] = v;
      }
      return { ok: true, pins: out };
    } catch (err) {
      const detail = err instanceof Error ? err.message : String(err);
      this.warnCorruptPinFile(pinFilePath, detail);
      return { ok: false };
    }
  }

  private warnCorruptPinFile(pinFilePath: string, detail: string): void {
    try {
      process.stderr.write(
        `[mcpbunker] Warning: corrupt tool hash pin file "${pinFilePath}" (${detail}); failing closed.\n`,
      );
    } catch {
      // Ignore stderr write errors
    }
  }

  private writePinFile(pinFilePath: string, pins: Record<string, string>): void {
    let tmpPath: string | undefined;
    try {
      const dir = path.dirname(pinFilePath);
      if (dir && !existsSync(dir)) {
        mkdirSync(dir, { recursive: true });
      }
      tmpPath = path.join(
        dir,
        `.${path.basename(pinFilePath)}.${process.pid}.${randomBytes(8).toString('hex')}.tmp`,
      );
      writeFileSync(tmpPath, `${JSON.stringify(pins, null, 2)}\n`, {
        encoding: 'utf8',
        mode: 0o600,
      });
      renameSync(tmpPath, pinFilePath);
      tmpPath = undefined;
    } catch {
      if (tmpPath) {
        try {
          unlinkSync(tmpPath);
        } catch {
          // Ignore temp cleanup failure
        }
      }
      // Intentionally ignore filesystem write errors (e.g. read-only mount) and keep in-memory pin.
    }
  }
}
