// namespace require of a helper that refuses .. and absolute paths: expected not reported
const h = require("./helper");
module.exports = function (app) {
  app.get("/f", (req, res) => {
    const r = h.resolveWithin("/srv/files", req.query.name);
    if (!r) { return res.status(400).end(); }
    res.sendFile(r.target);
  });
};
