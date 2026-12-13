import { pauseFor, historyFloor, clampStartDate, capPagedBody } from "../src/lib/supervisor.js";
let pass = 0, fail = 0;
const t = (n, ok) => { ok ? pass++ : (fail++, console.log("FAIL", n)); };

t("nothing paused", !pauseFor({}, "regular").paused);
t("all paused blocks every type", pauseFor({ all: { paused: true, message: "Break" } }, "poke").message === "Break");
t("own type paused", pauseFor({ regular: { paused: true } }, "regular").paused);
t("other type not blocked", !pauseFor({ regular: { paused: true } }, "stopped").paused);
t("missing controls safe", !pauseFor(null, "regular").paused);

const now = new Date("2026-12-13T15:00:00Z");
t("1 day = today", historyFloor(1, now) === "2026-12-13");
t("30 days", historyFloor(30, now) === "2026-11-14");
t("no limit", historyFloor(null, now) === null && historyFloor(0, now) === null);

t("no floor keeps request", clampStartDate("2026-01-01", null) === "2026-01-01");
t("empty request gets floor", clampStartDate("", "2026-11-14") === "2026-11-14");
t("older request raised", clampStartDate("2026-01-01", "2026-11-14") === "2026-11-14");
t("newer request kept", clampStartDate("2026-12-01", "2026-11-14") === "2026-12-01");

const body = { messages: Array.from({ length: 20 }, (_, i) => i), total: 500, totalPages: 25, page: 1 };
const c1 = capPagedBody(body, { maxRows: 50, page: 1, pageSize: 20, listKey: "messages" });
t("page 1 full", c1.messages.length === 20 && c1.total === 50 && c1.totalPages === 3);
const c3 = capPagedBody(body, { maxRows: 50, page: 3, pageSize: 20, listKey: "messages" });
t("page 3 trimmed to 10", c3.messages.length === 10);
const c4 = capPagedBody(body, { maxRows: 50, page: 4, pageSize: 20, listKey: "messages" });
t("past cap empty", c4.messages.length === 0);
t("no cap untouched", capPagedBody(body, { maxRows: null, page: 1, pageSize: 20, listKey: "messages" }) === body);
t("wrong key untouched", capPagedBody(body, { maxRows: 5, page: 1, pageSize: 20, listKey: "x" }) === body);
t("small total kept", capPagedBody({ messages: [1], total: 1, totalPages: 1 }, { maxRows: 50, page: 1, pageSize: 20, listKey: "messages" }).total === 1);

console.log(`supervisor: ${pass} passed, ${fail} failed`);
if (fail) process.exit(1);
