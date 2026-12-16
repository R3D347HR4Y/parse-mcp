/**
 * Access roles, per static token or per OAuth user.
 * - ro: read tools only
 * - rw: read and write tools
 * MCP_READ_ONLY=true caps everyone to ro; MCP_DISABLED_TOOLS applies to every role.
 */
export type Role = "ro" | "rw";

export function parseRole(raw: string | undefined): Role | null {
  const r = (raw || "").trim().toLowerCase();
  if (r === "ro" || r === "read" || r === "read-only" || r === "readonly") return "ro";
  if (r === "rw" || r === "write" || r === "read-write" || r === "readwrite") return "rw";
  return null;
}
