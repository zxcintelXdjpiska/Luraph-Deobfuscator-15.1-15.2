'use strict';
const luaparse = require('luaparse');

const MAX_BYTES = 512 * 1024;
const MAX_NODES = 100000;
const NAMESPACES = new Set(['Instance', 'UDim2', 'Path2DControlPoint', 'task']);
const CURVE_METHODS = new Set(['GetPositionOnCurve', 'GetTangentOnCurve',
  'GetPositionOnCurveArcLength', 'GetTangentOnCurveArcLength']);

const identifier = node => node?.type === 'Identifier' ? node.name : null;
const number = node => node?.type === 'NumericLiteral' && Number.isFinite(node.value)
  || node?.type === 'UnaryExpression' && node.operator === '-'
    && node.argument.type === 'NumericLiteral' && Number.isFinite(node.argument.value);
const string = node => node?.type === 'StringLiteral'
  ? /^(["'])([A-Za-z0-9_]+)\1$/.exec(node.raw)?.[2] ?? null : null;
const namedCall = (node, namespace, name) => node?.type === 'CallExpression'
  && node.base.type === 'MemberExpression' && node.base.indexer === '.'
  && identifier(node.base.base) === namespace && node.base.identifier.name === name;
const udim = node => namedCall(node, 'UDim2', 'new') && node.arguments.length === 4 && node.arguments.every(number);

function creation(statement) {
  if (statement?.type !== 'LocalStatement' || statement.variables.length !== 1 || statement.init.length !== 1) return null;
  const call = statement.init[0], name = identifier(statement.variables[0]);
  if (!name || NAMESPACES.has(name) || !namedCall(call, 'Instance', 'new')
    || call.arguments.length < 1 || call.arguments.length > 2) return null;
  const parent = call.arguments.length === 2 ? identifier(call.arguments[1]) : null;
  if (call.arguments.length === 2 && !parent) return null;
  return { name, className: string(call.arguments[0]), parent };
}

function method(statement, object, name, args = []) {
  const call = statement?.type === 'CallStatement' ? statement.expression : null;
  return call?.type === 'CallExpression' && call.base.type === 'MemberExpression'
    && call.base.indexer === ':' && identifier(call.base.base) === object
    && call.base.identifier.name === name && call.arguments.length === args.length
    && args.every((check, index) => check(call.arguments[index]));
}

function property(statement, object, name, check) {
  if (statement?.type !== 'AssignmentStatement' || statement.variables.length !== 1 || statement.init.length !== 1) return false;
  const target = statement.variables[0];
  return target.type === 'MemberExpression' && target.indexer === '.' && identifier(target.base) === object
    && target.identifier.name === name && check(statement.init[0]);
}

function controlPoints(node) {
  return node?.type === 'TableConstructorExpression' && node.fields.length >= 2 && node.fields.length <= 64
    && node.fields.every(field => field.type === 'TableValue' && namedCall(field.value, 'Path2DControlPoint', 'new')
      && field.value.arguments.length === 3 && field.value.arguments.every(udim));
}

function pathProbe(statements, start) {
  if (creation(statements[start])?.className !== 'ScreenGui') return null;
  const objects = new Map(), classes = new Map();
  for (let index = start; index < Math.min(statements.length, start + 64); index++) {
    const statement = statements[index], object = creation(statement);
    if (object) {
      if (!['ScreenGui', 'Frame', 'Path2D'].includes(object.className)
        || objects.has(object.name) || classes.has(object.className)) return null;
      if (object.className === 'ScreenGui' && object.parent) return null;
      const expectedParent = classes.get(object.className === 'Frame' ? 'ScreenGui' : 'Frame');
      if (object.parent && object.parent !== expectedParent?.name) return null;
      objects.set(object.name, object);
      classes.set(object.className, object);
      continue;
    }
    const gui = classes.get('ScreenGui'), frame = classes.get('Frame'), path = classes.get('Path2D');
    if (gui && method(statement, gui.name, 'Destroy')) {
      return frame && path && frame.parent === gui.name && path.parent === frame.name
        ? { start, end: index, names: [...objects.keys()] } : null;
    }
    if (frame && (property(statement, frame.name, 'Position', udim) || property(statement, frame.name, 'Size', udim))) continue;
    let parentWrite = false;
    for (const child of [frame, path]) {
      if (child && property(statement, child.name, 'Parent', value => !!identifier(value))) {
        const expectedParent = child === frame ? gui : frame, name = identifier(statement.init[0]);
        if (child.parent || !expectedParent || name !== expectedParent.name) return null;
        child.parent = name;
        parentWrite = true;
        break;
      }
    }
    if (parentWrite) continue;
    if (path && (method(statement, path.name, 'SetControlPoints', [controlPoints])
      || method(statement, path.name, 'GetLength')
      || [...CURVE_METHODS].some(name => method(statement, path.name, name, [number])))) continue;
    return null;
  }
  return null;
}

function folderProbe(statements, start) {
  const parent = creation(statements[start]), child = creation(statements[start + 3]);
  if (parent?.className !== 'Folder' || parent.parent || child?.className !== 'Folder'
    || child.parent !== parent.name || child.name === parent.name) return null;
  const name = string(statements[start + 4]?.init?.[0]);
  if (!name || !/^\d+$/.test(name)) return null;
  return method(statements[start + 1], parent.name, 'GetChildren')
    && method(statements[start + 2], parent.name, 'Destroy')
    && property(statements[start + 4], child.name, 'Name', value => string(value) === name)
    && method(statements[start + 5], parent.name, 'WaitForChild', [value => string(value) === name])
    && method(statements[start + 6], parent.name, 'Destroy')
    && method(statements[start + 7], child.name, 'Destroy')
    ? { start, end: start + 7, names: [parent.name, child.name] } : null;
}

function idleTask(statement) {
  const call = statement?.type === 'CallStatement' ? statement.expression : null;
  const delay = namedCall(call, 'task', 'delay');
  if (!(namedCall(call, 'task', 'spawn') || namedCall(call, 'task', 'defer') || delay)
    || call.arguments.length !== (delay ? 2 : 1) || (delay && !number(call.arguments[0]))) return false;
  const callback = call.arguments[delay ? 1 : 0];
  return callback.type === 'FunctionDeclaration' && !callback.identifier && (callback.body.length === 0
    || callback.body.length === 1 && namedCall(callback.body[0].expression, 'task', 'wait')
      && callback.body[0].expression.arguments.length === 1 && callback.body[0].expression.arguments[0].type === 'NumericLiteral'
      && callback.body[0].expression.arguments[0].value === 0);
}

function rootName(node) {
  while (node?.type === 'MemberExpression' || node?.type === 'IndexExpression') node = node.base;
  return identifier(node);
}

function evidence(statements) {
  const references = new Map(), shadowed = new Set();
  let count = 0;
  for (let index = 0; index < statements.length; index++) {
    const pending = [statements[index]];
    while (pending.length) {
      if (++count > MAX_NODES) return null;
      const node = pending.pop();
      if (node.type === 'Identifier') {
        if (!references.has(node.name)) references.set(node.name, new Set());
        references.get(node.name).add(index);
      }
      const writes = node.type === 'LocalStatement' || node.type === 'AssignmentStatement' ? node.variables
        : node.type === 'FunctionDeclaration' ? [node.identifier, ...node.parameters] : [];
      for (const target of writes) {
        const name = rootName(target);
        if (NAMESPACES.has(name)) shadowed.add(name);
      }
      const values = node.type === 'MemberExpression' ? [node.base]
        : node.type === 'TableKeyString' ? [node.value] : Object.values(node);
      for (const value of values) {
        if (Array.isArray(value)) {
          for (const child of value) if (child?.type) pending.push(child);
        } else if (value?.type) pending.push(value);
      }
    }
  }
  return { references, shadowed };
}

function hideAntiTamperProbes(source) {
  if (Buffer.byteLength(source, 'utf8') > MAX_BYTES) return source;
  try {
    const { body } = luaparse.parse(source, { luaVersion: '5.3', ranges: true, comments: false, scope: false });
    const info = evidence(body);
    if (!info || ['Instance', 'UDim2', 'Path2DControlPoint'].some(name => info.shadowed.has(name))) return source;
    const closed = probe => probe && probe.names.every(name => [...(info.references.get(name) || [])]
      .every(index => index >= probe.start && index <= probe.end));
    const paths = [];
    for (let index = 0; index < body.length; index++) {
      const probe = pathProbe(body, index);
      if (closed(probe)) { paths.push(probe); index = probe.end; }
    }
    if (!paths.length) return source;
    const hidden = new Set();
    const hide = probe => { for (let index = probe.start; index <= probe.end; index++) hidden.add(index); };
    for (const probe of paths) {
      hide(probe);
      const preceding = body[probe.start - 1];
      if (preceding?.type === 'CallStatement' && namedCall(preceding.expression, 'Instance', 'new')
        && preceding.expression.arguments.length === 1 && string(preceding.expression.arguments[0]) === 'Folder') hidden.add(probe.start - 1);
    }
    if (!info.shadowed.has('task')) {
      for (let index = 1; index < paths.length; index++) {
        const start = paths[index - 1].end + 1, end = paths[index].start - 1;
        if (start <= end && body.slice(start, end + 1).every(idleTask)) hide({ start, end });
      }
    }
    for (let index = 1; index < body.length; index++) {
      if (!hidden.has(index - 1)) continue;
      const probe = folderProbe(body, index);
      if (closed(probe)) { hide(probe); index = probe.end; }
    }
    const edits = [];
    for (const index of [...hidden].sort((a, b) => a - b)) {
      const previous = edits.at(-1);
      if (previous && previous.last + 1 === index) { previous.end = body[index].range[1]; previous.last = index; }
      else edits.push({ start: body[index].range[0], end: body[index].range[1], last: index });
    }
    for (const edit of edits.reverse()) {
      let { start, end } = edit;
      let replacement = ' ';
      const lineStart = source.lastIndexOf('\n', start - 1) + 1, nextLine = source.indexOf('\n', end);
      const lineEnd = nextLine < 0 ? source.length : nextLine;
      if (/^[\t \r]*$/.test(source.slice(lineStart, start)) && /^[\t \r]*$/.test(source.slice(end, lineEnd))) {
        start = lineStart;
        end = nextLine < 0 ? lineEnd : nextLine + 1;
        replacement = '';
      }
      source = source.slice(0, start) + replacement + source.slice(end);
    }
    return source.trim();
  } catch {
    return source;
  }
}

module.exports = { hideAntiTamperProbes };
