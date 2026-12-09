/**
 * secure_backup_tool.ts
 * Defensive pattern for an MCP tool that runs a database backup on a remote host via SSH.
 *
 * Principles (OWASP MCP Security Cheat Sheet):
 *  - every argument produced by the model is UNTRUSTED input;
 *  - validation with a strict schema (allowlists, tight regexes, .strict());
 *  - no local shell: execFile with an argument array;
 *  - ssh hands the remote command to a shell on the server: so validate AND quote;
 *  - policies (e.g. read-only) are enforced in the server code, never in the prompt;
 *  - DB credentials stay out of the tool arguments (.pgpass on the remote host).
 *
 * Registration: use backupDatabase() as the handler and pass BackupInput as the tool
 * input schema. This matches the current MCP TypeScript SDK README, where tools are
 * registered with inputSchema: z.object(...). In SDK versions that only accept a raw
 * shape (older server.tool() style), pass BackupInput.shape instead: .strict() is lost
 * at registration, but the BackupInput.parse() call inside the handler still rejects
 * extra fields. Check the SDK version you actually use.
 */
import { execFile } from "node:child_process";
import { promisify } from "node:util";
import path from "node:path";
import { z } from "zod";

const execFileAsync = promisify(execFile);

// Configuration owned by whoever operates the server, NEVER by the model.
const CONFIG = {
  // Read-only by default: backups must be enabled explicitly
  readOnly: process.env.MCP_READ_ONLY !== "false",
  allowedHosts: new Set(["db-staging.internal.example"]), // placeholder
  sshUser: "backup-bot", // dedicated least-privilege user
  backupDir: "/var/backups/mcp",
  timeoutMs: 10 * 60_000,
};

// Strict schema: anything not expected is rejected.
export const BackupInput = z
  .object({
    host: z
      .string()
      .refine((h) => CONFIG.allowedHosts.has(h), "host not in allowlist"),
    database: z
      .string()
      .regex(/^[A-Za-z0-9_]{1,63}$/, "invalid database name"),
    fileName: z
      .string()
      .regex(/^[A-Za-z0-9_-]{1,64}$/, "invalid file name"),
  })
  .strict(); // rejects extra fields invented by the model

/** POSIX quoting: wraps in single quotes and escapes embedded single quotes. */
function quotePosix(value: string): string {
  return `'${value.replace(/'/g, `'\\''`)}'`;
}

export async function backupDatabase(rawArgs: unknown) {
  // 1. Server-side policy: no model argument can override it
  if (CONFIG.readOnly) {
    throw new Error("Read-only policy is active: backups are not allowed");
  }

  // 2. Validation: if it fails, no command is executed
  const args = BackupInput.parse(rawArgs);

  // 3. Destination path built by the server and confined to the expected directory
  const destination = path.posix.join(CONFIG.backupDir, `${args.fileName}.dump`);
  if (!destination.startsWith(CONFIG.backupDir + "/")) {
    throw new Error("Destination path is outside the allowed directory");
  }

  // 4. Remote command: values already validated AND quoted (defense in depth)
  const remoteCommand = [
    "pg_dump",
    "--format=custom",
    `--file=${quotePosix(destination)}`,
    `--dbname=${quotePosix(args.database)}`,
  ].join(" ");

  // 5. No local shell: execFile with an argument array.
  //    BatchMode avoids interactive prompts, StrictHostKeyChecking rejects unknown hosts.
  await execFileAsync(
    "ssh",
    [
      "-o", "BatchMode=yes",
      "-o", "StrictHostKeyChecking=yes",
      "-l", CONFIG.sshUser,
      "--",
      args.host,
      remoteCommand,
    ],
    { timeout: CONFIG.timeoutMs, maxBuffer: 1024 * 1024 },
  );

  // 6. Structured log of the call (no secrets), ready to ship to the SIEM
  console.error(
    JSON.stringify({ event: "mcp_tool_call", tool: "backup_database", host: args.host, database: args.database, destination }),
  );

  return { content: [{ type: "text", text: `Backup completed: ${destination}` }] };
}

// Local demo: shows that non-conforming input is rejected BEFORE anything runs.
if (process.env.DEMO === "1") {
  const cases: unknown[] = [
    { host: "db-staging.internal.example", database: "app_db", fileName: "backup-2026-12-01" },
    { host: "db-staging.internal.example", database: "name with spaces; and symbols", fileName: "x" },
    { host: "unexpected-host.example", database: "app_db", fileName: "x" },
    { host: "db-staging.internal.example", database: "app_db", fileName: "x", extra: "invented field" },
  ];
  for (const c of cases) {
    const result = BackupInput.safeParse(c);
    console.log(result.success ? "ACCEPTED" : "REJECTED", JSON.stringify(c));
  }
}
