/**
 * group_class: grouped counts and metrics for every role, ro included.
 *
 * aggregate_class takes a free MongoDB pipeline, which can rename and reshape
 * fields past any name filter, so it is reserved to rw callers. Here the caller
 * only gives plain parameters: every field must exist in the class schema with a
 * simple type, every operator comes from a short list, and the pipeline is built
 * by this file. The result says nothing that query_class would not already show.
 */

export interface SchemaField {
  type: string;
  targetClass?: string;
}
export type SchemaFields = Record<string, SchemaField>;

type Json = Record<string, unknown>;
type Stage = Record<string, unknown>;

export interface GroupPlan {
  /** Sorted, limited rows (one more than the limit, to know if some are missing). */
  rows: Stage[];
  /** Number of groups and of objects in them, before the limit. */
  totals: Stage[];
  limit: number;
  /** Turns raw rows into named, readable ones. */
  readRow(raw: Json): Json;
}

/** Refused parameters: the message is meant for the caller. */
export class GroupError extends Error {}

const DATE_FORMATS: Record<string, string> = {
  hour: "%Y-%m-%dT%H:00",
  day: "%Y-%m-%d",
  week: "%G-W%V",
  month: "%Y-%m",
  year: "%Y",
  weekday: "%u",
  hourOfDay: "%H",
};
const GROUPABLE = new Set(["String", "Number", "Boolean", "Date", "Pointer"]);
const METRIC_TYPES: Record<string, Set<string>> = {
  sum: new Set(["Number"]),
  avg: new Set(["Number"]),
  min: new Set(["Number", "Date"]),
  max: new Set(["Number", "Date"]),
  countDistinct: GROUPABLE,
};
const COMPARISONS = new Set(["$eq", "$ne", "$gt", "$gte", "$lt", "$lte"]);
const HAVING_OPERATORS = COMPARISONS;
const MAX_GROUP_FIELDS = 3;
const MAX_METRICS = 5;
const MAX_WHERE_DEPTH = 5;

const isObject = (v: unknown): v is Json => v !== null && typeof v === "object" && !Array.isArray(v);

function objects(value: unknown, name: string, max: number): unknown[] {
  if (value === undefined) return [];
  if (!Array.isArray(value)) throw new GroupError(`${name} must be an array.`);
  if (value.length > max) throw new GroupError(`${name}: ${max} entries at most.`);
  return value;
}

/** Silently ignoring a misspelled parameter would return a wrong figure. */
function onlyKeys(value: Json, allowed: string[], name: string) {
  const unknown = Object.keys(value).find((k) => !allowed.includes(k));
  if (unknown !== undefined) {
    throw new GroupError(`Unknown "${unknown.slice(0, 60)}" in ${name} (allowed: ${allowed.join(", ")}).`);
  }
}

function fieldOf(fields: SchemaFields, name: unknown, allowed: Set<string>, use: string): SchemaField {
  if (typeof name !== "string" || !Object.prototype.hasOwnProperty.call(fields, name)) {
    throw new GroupError(`Unknown field "${String(name).slice(0, 60)}" in ${use}. See get_class_schema.`);
  }
  const field = fields[name];
  if (!allowed.has(field.type)) {
    throw new GroupError(`Field "${name}" (${field.type}) cannot be used in ${use}.`);
  }
  return field;
}

/** A filter value in the form MongoDB stores it; Parse turns ISO strings of Date fields into dates. */
function whereValue(name: string, field: SchemaField, value: unknown): string | number | boolean {
  const bad = (expected: string) => new GroupError(`where: "${name}" expects ${expected}.`);
  switch (field.type) {
    case "Pointer": {
      if (isObject(value) && value.className !== undefined && value.className !== field.targetClass) {
        throw bad(`a pointer to ${field.targetClass}`);
      }
      const id = isObject(value) ? value.objectId : value;
      if (typeof id !== "string" || !id) throw bad(`an objectId or a pointer to ${field.targetClass}`);
      return `${field.targetClass}$${id}`;
    }
    case "Date": {
      const iso = isObject(value) ? value.iso : value;
      if (typeof iso !== "string" || !/^\d{4}-\d{2}-\d{2}/.test(iso) || Number.isNaN(Date.parse(iso))) {
        throw bad("an ISO 8601 date");
      }
      return new Date(iso).toISOString();
    }
    case "Number":
      if (typeof value !== "number") throw bad("a number");
      return value;
    case "Boolean":
      if (typeof value !== "boolean") throw bad("true or false");
      return value;
    default:
      if (typeof value !== "string") throw bad("a string");
      return value;
  }
}

function matchStage(fields: SchemaFields, where: unknown, depth = 0): Json {
  if (!isObject(where)) throw new GroupError("where must be an object.");
  if (depth > MAX_WHERE_DEPTH) throw new GroupError("where is nested too deeply.");
  const clauses: Json[] = [];
  for (const [name, condition] of Object.entries(where)) {
    if (name === "$and" || name === "$or") {
      if (!Array.isArray(condition) || condition.length === 0) {
        throw new GroupError(`where: ${name} expects a non-empty array.`);
      }
      clauses.push({ [name]: condition.map((c) => matchStage(fields, c, depth + 1)) });
      continue;
    }
    const field = fieldOf(fields, name, GROUPABLE, "where");
    // Raw column for pointers: Parse would otherwise leave their values unconverted in operators.
    const column = field.type === "Pointer" ? `_p_${name}` : name;
    const operators = isObject(condition) && !("__type" in condition) ? condition : { $eq: condition };
    if (Object.keys(operators).length === 0) throw new GroupError(`where: empty condition on "${name}".`);
    const converted: Json = {};
    for (const [op, value] of Object.entries(operators)) {
      if (COMPARISONS.has(op)) {
        converted[op] = whereValue(name, field, value);
      } else if (op === "$in" || op === "$nin") {
        if (!Array.isArray(value)) throw new GroupError(`where: ${op} on "${name}" expects an array.`);
        const values = value.map((v) => whereValue(name, field, v));
        // Parse rebuilds arrays of Date fields as objects, which MongoDB refuses: spell them out.
        if (field.type !== "Date") converted[op] = values;
        else if (values.length === 0) throw new GroupError(`where: ${op} on "${name}" is empty.`);
        else {
          clauses.push(
            op === "$in"
              ? { $or: values.map((v) => ({ [column]: { $eq: v } })) }
              : { $and: values.map((v) => ({ [column]: { $ne: v } })) }
          );
        }
      } else if (op === "$exists") {
        if (typeof value !== "boolean") throw new GroupError(`where: $exists on "${name}" expects true or false.`);
        converted[op] = value;
      } else {
        throw new GroupError(
          `where: operator "${op.slice(0, 40)}" is not supported here ` +
            "(use $eq, $ne, $gt, $gte, $lt, $lte, $in, $nin, $exists, $and, $or)."
        );
      }
    }
    if (Object.keys(converted).length > 0) clauses.push({ [column]: converted });
  }
  return clauses.length === 0 ? {} : { $and: clauses };
}

function timezoneOf(value: unknown): string {
  if (value === undefined) return "UTC";
  try {
    if (typeof value !== "string") throw new Error();
    new Intl.DateTimeFormat("en", { timeZone: value });
    return value;
  } catch {
    throw new GroupError('timezone must be an IANA name, for example "Europe/Paris".');
  }
}

/** Parse rewrites field names in $group, except objectId. */
const reference = (name: unknown) => (name === "objectId" ? "$_id" : `$${name}`);

/** Parse encodes dates as { __type: "Date", iso } and pointer columns as "Class$id". */
function readable(value: unknown, pointer: boolean): unknown {
  if (pointer && typeof value === "string") return value.slice(value.indexOf("$") + 1);
  if (value instanceof Date) return value.toISOString();
  if (isObject(value) && value.__type === "Date") return value.iso;
  return value ?? null;
}

export function planGroup(fields: SchemaFields, args: Json, maxRows: number): GroupPlan {
  onlyKeys(
    args,
    ["className", "groupBy", "where", "metrics", "having", "order", "limit", "timezone", "includeEmpty"],
    "arguments"
  );
  const timezone = timezoneOf(args.timezone);
  if (args.includeEmpty !== undefined && typeof args.includeEmpty !== "boolean") {
    throw new GroupError("includeEmpty must be true or false.");
  }

  // Internal output names, so they never collide with a schema field Parse would rewrite.
  const id: Json = {};
  const project: Json = { _id: 0, mcp_count: 1 };
  const columns = new Map<string, { raw: string; pointer: boolean }>([["count", { raw: "mcp_count", pointer: false }]]);
  const addColumn = (name: string, raw: string, pointer: boolean) => {
    if (columns.has(name)) throw new GroupError(`"${name}" is used twice.`);
    columns.set(name, { raw, pointer });
  };

  const groupNames: string[] = [];
  objects(args.groupBy, "groupBy", MAX_GROUP_FIELDS).forEach((entry, i) => {
    const spec = isObject(entry) ? entry : { field: entry };
    onlyKeys(spec, ["field", "by"], "groupBy");
    const field = fieldOf(fields, spec.field, GROUPABLE, "groupBy");
    const raw = `mcp_g${i}`;
    if (spec.by === undefined) {
      id[raw] = reference(spec.field);
    } else {
      if (field.type !== "Date" || typeof spec.by !== "string" || !Object.hasOwn(DATE_FORMATS, spec.by)) {
        throw new GroupError(`groupBy: "by" is for Date fields: ${Object.keys(DATE_FORMATS).join(", ")}.`);
      }
      id[raw] = { $dateToString: { format: DATE_FORMATS[spec.by], date: `$${spec.field}`, timezone } };
    }
    project[raw] = `$_id.${raw}`;
    addColumn(String(spec.field), raw, field.type === "Pointer");
    groupNames.push(raw);
  });

  const group: Json = { _id: id, mcp_count: { $sum: 1 } };
  const metricNames = new Set(["count"]);
  objects(args.metrics, "metrics", MAX_METRICS).forEach((entry, i) => {
    if (!isObject(entry)) throw new GroupError('metrics entries look like { "op": "sum", "field": "price" }.');
    onlyKeys(entry, ["op", "field"], "metrics");
    const op = entry.op;
    if (typeof op !== "string" || !Object.hasOwn(METRIC_TYPES, op)) {
      throw new GroupError(`metrics: op must be one of ${Object.keys(METRIC_TYPES).join(", ")}.`);
    }
    fieldOf(fields, entry.field, METRIC_TYPES[op], `metrics (${op})`);
    const raw = `mcp_m${i}`;
    group[raw] = { [op === "countDistinct" ? "$addToSet" : `$${op}`]: reference(entry.field) };
    project[raw] = op === "countDistinct" ? { $size: `$${raw}` } : 1;
    const name = `${op}_${entry.field}`;
    addColumn(name, raw, false);
    metricNames.add(name);
  });

  const having: Json = {};
  if (args.having !== undefined) {
    if (!isObject(args.having)) throw new GroupError('having looks like { "count": { "$gte": 8 } }.');
    for (const [name, condition] of Object.entries(args.having)) {
      if (!metricNames.has(name)) {
        throw new GroupError(`having: unknown "${name.slice(0, 60)}" (available: ${[...metricNames].join(", ")}).`);
      }
      const operators = isObject(condition) ? condition : { $eq: condition };
      for (const [op, value] of Object.entries(operators)) {
        if (!HAVING_OPERATORS.has(op) || typeof value !== "number") {
          throw new GroupError("having: use $eq, $ne, $gt, $gte, $lt, $lte with a number.");
        }
      }
      if (Object.keys(operators).length === 0) throw new GroupError(`having: empty condition on "${name}".`);
      having[columns.get(name)!.raw] = operators;
    }
  }

  const order = args.order === undefined ? "-count" : args.order;
  const orderName = typeof order === "string" ? order.replace(/^-/, "") : "";
  const orderColumn = columns.get(orderName);
  if (!orderColumn) throw new GroupError(`order must be one of ${[...columns.keys()].join(", ")} ("-" for descending).`);
  const sort: Json = { [orderColumn.raw]: String(order).startsWith("-") ? -1 : 1 };
  for (const raw of groupNames) if (!(raw in sort)) sort[raw] = 1; // stable order between equal rows

  const limit = args.limit === undefined ? Math.min(100, maxRows) : args.limit;
  if (typeof limit !== "number" || !Number.isInteger(limit) || limit < 1 || limit > maxRows) {
    throw new GroupError(`limit must be between 1 and ${maxRows}.`);
  }

  const base: Stage[] = [];
  if (args.where !== undefined) base.push({ $match: matchStage(fields, args.where) });
  base.push({ $group: group }, { $project: project });
  const filter: Json = { ...having };
  if (args.includeEmpty !== true) for (const raw of groupNames) filter[raw] = { $ne: null };
  if (Object.keys(filter).length > 0) base.push({ $match: filter });

  return {
    rows: [...base, { $sort: sort }, { $limit: limit + 1 }],
    totals: [...base, { $group: { _id: null, mcp_groups: { $sum: 1 }, mcp_objects: { $sum: "$mcp_count" } } }],
    limit,
    readRow: (raw) => {
      const row: Json = {};
      for (const [name, column] of columns) row[name] = readable(raw[column.raw], column.pointer);
      return row;
    },
  };
}
