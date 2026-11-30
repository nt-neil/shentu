// destructured require of a helper that refuses .. and absolute paths: expected not reported
const { resolveWithin } = require("./helper");
module.exports = function (app) {
  app.get("/f", (req, res) => {
    const r = resolveWithin("/srv/files", req.query.name);
    if (!r) { return res.status(400).end(); }
    res.sendFile(r.target);
  });
};
