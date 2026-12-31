import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { GroupError, SchemaFields, planGroup } from "../src/group.js";
import { ToolPolicy, checkToolCall, isToolAllowed } from "../src/security.js";

const fields: SchemaFields = {
  objectId: { type: "String" },
  createdAt: { type: "Date" },
  status: { type: "String" },
  price: { type: "Number" },
  pro: { type: "Pointer", targetClass: "_User" },
  tags: { type: "Array" },
  extra: { type: "Object" },
};
const plan = (args: Record<string, unknown>) => planGroup(fields, { className: "Booking", ...args }, 1000);
const refused = (args: Record<string, unknown>, message: RegExp) =>
  assert.throws(() => plan(args), (e) => e instanceof GroupError && message.test(e.message));

const ro: ToolPolicy = {
  readOnly: true,
  aggregateMaxResults: 1000,
  disabledTools: new Set(),
  enabledTools: new Set(),
  blockedClasses: new Set(["_Session"]),
  redactedFields: new Set(),
};
const check = (args: Record<string, unknown>) => checkToolCall(ro, "group_class", { className: "_User", ...args });

describe("read-only policy", () => {
  it("offers group_class but still not aggregate_class", () => {
    assert.equal(isToolAllowed(ro, "group_class"), true);
    assert.equal(isToolAllowed(ro, "aggregate_class"), false);
  });

  it("refuses credential and internal fields everywhere", () => {
    for (const field of ["_hashed_password", "_perishable_token", "sessionToken", "password", "authData.apple.x"]) {
      assert.ok(check({ groupBy: [field] }), `groupBy ${field}`);
      assert.ok(check({ groupBy: [{ field }] }), `groupBy object ${field}`);
      assert.ok(check({ groupBy: field }), `groupBy string ${field}`);
      assert.ok(check({ metrics: [{ op: "countDistinct", field }] }), `metric ${field}`);
      assert.ok(check({ where: { [field]: "x" } }), `where ${field}`);
      assert.ok(check({ where: { $or: [{ [field]: { $gt: "a" } }] } }), `nested where ${field}`);
    }
  });

  it("refuses blocked classes and accepts a normal call", () => {
    assert.ok(check({ className: "_Session" }));
    assert.equal(check({ className: "Booking", groupBy: ["pro"], having: { count: { $gte: 8 } } }), null);
  });
});

describe("planGroup", () => {
  it("refuses fields outside the schema or without a simple type", () => {
    refused({ groupBy: ["nope"] }, /Unknown field/);
    refused({ groupBy: ["constructor"] }, /Unknown field/);
    refused({ groupBy: ["_hashed_password"] }, /Unknown field/);
    refused({ groupBy: ["extra.secret"] }, /Unknown field/);
    refused({ groupBy: ["tags"] }, /cannot be used/);
    refused({ where: { extra: "x" } }, /cannot be used/);
    refused({ metrics: [{ op: "sum", field: "status" }] }, /cannot be used/);
    refused({ metrics: [{ op: "constructor", field: "price" }] }, /op must be/);
    refused({ groupBy: [{ field: "createdAt", by: "constructor" }] }, /for Date fields/);
  });

  it("refuses operators and values it does not convert", () => {
    refused({ where: { $expr: {} } }, /Unknown field/);
    refused({ where: { status: { $regex: "a" } } }, /not supported/);
    refused({ where: { pro: { $inQuery: {} } } }, /not supported/);
    refused({ where: { status: { $eq: { $gt: "" } } } }, /expects a string/);
    refused({ where: { price: "12" } }, /expects a number/);
    refused({ where: { createdAt: { $gte: "yesterday" } } }, /ISO 8601/);
    refused({ where: { pro: { __type: "Pointer", className: "Other", objectId: "a" } } }, /pointer to _User/);
    refused({ where: { status: {} } }, /empty condition/);
    refused({ having: { count: { $where: "1" } } }, /having/);
    refused({ having: { price: { $gt: 1 } } }, /unknown "price"/);
  });

  it("refuses unknown parameters instead of ignoring them", () => {
    refused({ filter: {} }, /Unknown "filter"/);
    refused({ groupBy: [{ field: "createdAt", unit: "day" }] }, /Unknown "unit"/);
  });

  it("caps rows, fields and nesting", () => {
    refused({ limit: 1001 }, /limit/);
    refused({ limit: 0 }, /limit/);
    refused({ groupBy: ["status", "price", "pro", "createdAt"] }, /3 entries/);
    refused({ timezone: "Mars/Base" }, /IANA/);
    let where: Record<string, unknown> = { status: "a" };
    for (let i = 0; i < 8; i++) where = { $and: [where] };
    refused({ where }, /nested/);
  });

  it("only builds read stages", () => {
    const { rows, totals } = plan({
      groupBy: ["pro", { field: "createdAt", by: "week" }],
      where: { status: "ok" },
      metrics: [{ op: "sum", field: "price" }],
      having: { count: { $gte: 8 } },
    });
    const stages = [...rows, ...totals].flatMap((s) => Object.keys(s));
    assert.deepEqual([...new Set(stages)].sort(), ["$group", "$limit", "$match", "$project", "$sort"]);
  });
});
