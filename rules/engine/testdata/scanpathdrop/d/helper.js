const path = require("path");
function resolveWithin(base, t) {
  if (typeof t !== "string" || !t) { return null; }
  const n = path.normalize(t);
  if (n.split(path.sep).includes("..") || path.isAbsolute(n)) { return null; }
  const target = path.resolve(base, n);
  const rel = path.relative(path.resolve(base), target);
  if (rel.startsWith("..")) { return null; }
  return { target };
}
module.exports = { resolveWithin };
