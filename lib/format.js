export const MAX_BLOB = 256 * 1024;
export const MAX_BODY = 360 * 1024;
export const MAX_TIME = Date.UTC(9999, 11, 31, 23, 59, 59, 999);
export const MAX_REVISION = 2 ** 31 - 1;
export const MAX_PAGE = 100;

export class Rejected extends Error {
  constructor(status, code, message) {
    super(message);
    this.name = 'Rejected';
    this.code = code;
    this.status = status;
  }
}

export function expect(condition, code, message, status = 400) {
  if (!condition) {
    throw new Rejected(status, code, message);
  }
}

export function exact(value, fields, label) {
  expect(value && typeof value === 'object' && !Array.isArray(value) &&
    Object.keys(value).length === fields.length &&
    fields.every((key) => Object.hasOwn(value, key)), 'invalid_shape',
  `${label} must contain exactly ${fields.join(', ')}`);
  return value;
}

export function slug(value, field) {
  expect(typeof value === 'string' && /^[a-z][a-z0-9-]{0,47}$/.test(value),
    'invalid_id', `${field} must be a lowercase identifier`);
  return value;
}

export function operationId(value, field) {
  expect(typeof value === 'string' && /^[0-9a-f]{32}$/.test(value),
    'invalid_operation_id', `${field} must contain 32 lowercase hex digits`);
  return value;
}

export function digest(value, field = 'digest') {
  expect(typeof value === 'string' && /^[0-9a-f]{64}$/.test(value),
    'invalid_digest', `${field} must be a lowercase SHA-256 digest`);
  return value;
}

export function number(value, field, min, max) {
  expect(Number.isSafeInteger(value) && !Object.is(value, -0) &&
    value >= min && value <= max, 'invalid_number', `${field} must be between ${min} and ${max}`);
  return value;
}

export function decimal(value, field, min, max) {
  expect(typeof value === 'string' && /^(0|[1-9][0-9]*)$/.test(value),
    'invalid_number', `${field} must be a decimal integer`);
  return number(Number(value), field, min, max);
}

export function choice(value, field, choices) {
  expect(choices.includes(value), 'invalid_choice', `${field} must be one of ${choices.join(', ')}`);
  return value;
}

export function bytes(encoded, field, min, max = min) {
  expect(typeof encoded === 'string' && encoded.length <= 4 * Math.ceil(max / 3) &&
    encoded.length >= 4 * Math.ceil(min / 3), 'invalid_encoding', `${field} has an invalid length`);
  const data = Buffer.from(encoded, 'base64');
  expect(data.toString('base64') === encoded && data.length >= min && data.length <= max,
    'invalid_encoding', `${field} must be canonical base64`);
  return data;
}
