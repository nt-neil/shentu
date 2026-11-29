const path = require("path");
function resolveWithin(base, t) {
  const target = path.resolve(base, t);
  return { target };
}
module.exports = { resolveWithin };
