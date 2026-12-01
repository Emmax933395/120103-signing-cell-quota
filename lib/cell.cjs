'use strict';

// 隔离的签名工位。每个工位只持有自己的演练 Ed25519 密钥，只能针对
// 计划为其登记的产品批次、清单版次、设备用途与实际实物号签名。
// 工位不接触全局额度账本；额度由计划端在授予作业前检查并扣占。

const crypto = require('node:crypto');
const { fail, str } = require('./model.cjs');

// 工位只依赖计划给它的授权摘要，不认识工艺正文，也不接触全局额度账本。
function requireAuthorization(cell, order) {
  const found = cell.authorizations?.find((candidate) => candidate.order === order);
  if (!found) throw fail('CELL_NOT_FOR_ORDER', `工位 ${cell.id} 未获准为 ${order} 签发`);
  return found;
}

function loadKeyPair(pem) {
  let privateKey;
  try {
    privateKey = crypto.createPrivateKey(pem);
  } catch (error) {
    throw fail('BAD_KEY', `演练私钥无法读取：${error.message}`);
  }
  if (privateKey.asymmetricKeyType !== 'ed25519') throw fail('BAD_KEY', '演练私钥必须是 Ed25519');
  const publicKey = crypto.createPublicKey(privateKey);
  return { privateKey, publicKey, publicPem: publicKey.export({ type: 'spki', format: 'pem' }) };
}

function generateKeyPair() {
  const { privateKey, publicKey } = crypto.generateKeyPairSync('ed25519');
  return {
    privateKeyPem: privateKey.export({ type: 'pkcs8', format: 'pem' }),
    publicKeyPem: publicKey.export({ type: 'spki', format: 'pem' }),
  };
}

// 签名载荷只含签发身份及其绑定：工位代、代次、实物号、工单、产线、
// 清单版次与摘要、设备用途。不含原始工艺正文。
function signingPayload(identity, binding, serial) {
  return Buffer.from(JSON.stringify({
    algorithm: 'Ed25519',
    identity,
    cell: binding.cell,
    generation: binding.generation,
    serial,
    order: binding.order,
    line: binding.line,
    revision: binding.revision,
    head: binding.head,
    face: binding.face,
  }), 'utf8');
}

// 工位能看到的授权摘要：不含工单正文以外的工艺内容。
function publicBinding(cell, authorization, generation = cell.generation) {
  return {
    cell: cell.id,
    generation,
    order: authorization.order,
    line: authorization.line,
    revision: authorization.revision,
    head: authorization.head,
    face: authorization.face,
    approvals: authorization.approvals,
    serials: authorization.serials,
    changedSerial: authorization.changedSerial,
  };
}

function createCell(plan, options) {
  const { cell, privateKeyPem, requireKey = true } = options;
  const entry = plan.cells.find((candidate) => candidate.id === cell);
  if (!entry) throw fail('UNKNOWN_CELL', `没有工位 ${cell}`);
  if (typeof privateKeyPem !== 'string' || !privateKeyPem) {
    throw fail('BAD_KEY', '工位需要演练 Ed25519 私钥');
  }
  let key = loadKeyPair(privateKeyPem);
  let generation = options.generation ?? entry.generation;
  let available = requireKey;
  const accepted = new Map();
  const signed = new Map();
  const delivered = new Map();
  const lost = new Set();
  const rejected = [];

  function liveEntry() {
    const live = plan.cells.find((candidate) => candidate.id === cell);
    if (!live) throw fail('CELL_NOT_FOUND', `工位 ${cell} 已不在计划中`);
    return live;
  }

  function bindingFor(order) {
    const live = liveEntry();
    const authorization = requireAuthorization(live, order);
    return { live, binding: publicBinding(live, authorization, generation) };
  }

  function assertAvailable(action) {
    if (!available) throw fail('CELL_UNAVAILABLE', `工位 ${cell} 的签钥暂不可得，停止${action}`);
  }

  return {
    describe() {
      const live = plan.cells.find((candidate) => candidate.id === cell);
      return {
        cell,
        generation,
        available,
        publicKey: key.publicPem,
        authorizations: (live?.authorizations ?? []).map((authorization) =>
          publicBinding(live, authorization, generation)),
      };
    },

    // 验收独立工位收到的发行请求：只接受计划批准的产品批次、清单版次、
    // 设备用途与实际实物号。
    accept(request) {
      assertAvailable('验收新请求');
      const requestId = str(request.requestId, '请求编号');
      const order = str(request.order, '工单');
      const serial = str(request.serial, '实物号');
      if (request.cell !== undefined && request.cell !== cell) {
        throw fail('WRONG_CELL', `请求不是发给工位 ${cell}`);
      }
      if (request.generation !== undefined && request.generation !== generation) {
        throw fail('STALE_GENERATION', `工位 ${cell} 当前代次为 ${generation}`);
      }
      const { binding } = bindingFor(order);
      if (request.revision !== undefined && request.revision !== binding.revision) {
        throw fail('REVISION_NOT_APPROVED', `工位 ${cell} 只获准清单版次 ${binding.revision}`);
      }
      if (request.head !== undefined && request.head !== binding.head) {
        throw fail('HEAD_NOT_APPROVED', `工位 ${cell} 的清单摘要与批准不符`);
      }
      if (request.face !== undefined && request.face !== binding.face) {
        throw fail('FACE_NOT_APPROVED', `工位 ${cell} 未获准用于 ${request.face} 用途`);
      }
      if (!binding.serials.includes(serial)) {
        throw fail('SERIAL_NOT_IN_MANIFEST', `实物号 ${serial} 不在工单 ${order} 的批准清单中`);
      }
      if (binding.changedSerial === serial) {
        throw fail('SERIAL_NOT_IN_MANIFEST', `实物号 ${serial} 已被版次 ${binding.revision} 替换`);
      }
      accepted.set(requestId, { requestId, order, serial, binding, identity: null });
      return {
        type: 'accepted',
        requestId,
        cell,
        generation,
        order,
        serial,
        revision: binding.revision,
        head: binding.head,
        face: binding.face,
        approvals: binding.approvals,
        publicKey: key.publicPem,
      };
    },

    // 按计划端给出的签发身份实际签名。身份在签发时固定，之后不再改变。
    sign(requestId, identity) {
      assertAvailable('签名');
      const request = accepted.get(requestId);
      if (!request) throw fail('NOT_ACCEPTED', `工位 ${cell} 没有验收请求 ${requestId}`);
      if (request.identity !== null && request.identity !== identity) {
        throw fail('IDENTITY_MISMATCH', `请求 ${requestId} 已绑定签发身份 ${request.identity}`);
      }
      // 代次或授权在验收后可能已改变：签前按最新计划再核对一次。
      const { binding } = bindingFor(request.order);
      if (binding.revision !== request.binding.revision || binding.head !== request.binding.head) {
        throw fail('AUTHORIZATION_CHANGED', `工位 ${cell} 的 ${request.order} 授权在验收后已改变`);
      }
      request.identity = str(identity, '签发身份');
      request.binding = binding;
      const payload = signingPayload(request.identity, request.binding, request.serial);
      const signature = crypto.sign(null, payload, key.privateKey).toString('base64url');
      const record = {
        identity: request.identity,
        cell,
        generation,
        serial: request.serial,
        order: request.order,
        line: request.binding.line,
        revision: request.binding.revision,
        head: request.binding.head,
        face: request.binding.face,
        algorithm: 'Ed25519',
        signature,
        publicKey: key.publicPem,
        requestId,
      };
      signed.set(record.identity, record);
      if (!lost.has(record.identity)) delivered.set(record.identity, record);
      return { type: 'signed', ...record };
    },

    // 签名已经写出但回执将在换出后丢失。工位不伪造成功回执。
    loseReceipt(identity) {
      const record = signed.get(identity);
      if (!record) throw fail('UNKNOWN_SIGNATURE', `工位 ${cell} 没有签发 ${identity}`);
      lost.add(identity);
      delivered.delete(identity);
      return { type: 'receipt-lost', identity, cell, generation };
    },

    // 独立验收到的未完成签发：请求已验收、工位声称已签，但未取得回执。
    pending() {
      return [...signed.values()]
        .filter((record) => lost.has(record.identity))
        .map((record) => ({
          identity: record.identity,
          cell,
          generation: record.generation,
          order: record.order,
          serial: record.serial,
          revision: record.revision,
          head: record.head,
        }));
    },

    // 回执：签名由工位公钥当场核对，核对的是签发身份绑定的实物号与版次。
    reconcile(identity) {
      assertAvailable('回报回执');
      const record = signed.get(identity);
      if (!record) throw fail('UNKNOWN_SIGNATURE', `工位 ${cell} 没有签发 ${identity}`);
      const payload = signingPayload(record.identity, {
        cell: record.cell,
        generation: record.generation,
        order: record.order,
        line: record.line,
        revision: record.revision,
        head: record.head,
        face: record.face,
      }, record.serial);
      const valid = crypto.verify(null, payload, key.publicKey, Buffer.from(record.signature, 'base64url'));
      if (valid) {
        lost.delete(identity);
        delivered.set(identity, record);
      }
      return {
        type: 'receipt',
        identity,
        cell,
        generation: record.generation,
        valid,
        signature: record.signature,
        publicKey: key.publicPem,
        signedAt: record.requestId,
      };
    },

    // 代次更换：旧密钥停止使用，旧签名仍可核对。
    replace(generationNew, privateKeyPem) {
      if (!Number.isInteger(generationNew) || generationNew <= generation) {
        throw fail('BAD_CELL_GENERATION', '新代次必须晚于当前代次');
      }
      const previous = { generation, publicKey: key.publicPem };
      key = loadKeyPair(privateKeyPem);
      generation = generationNew;
      available = true;
      return { type: 'replaced', cell, from: previous.generation, to: generation, previous };
    },

    // 签钥轮换：之后只接受新身份，旧签名仍可用旧公钥核对。
    rotate(privateKeyPem) {
      const previous = { generation, publicKey: key.publicPem };
      key = loadKeyPair(privateKeyPem);
      return { type: 'rotated', cell, generation, previous };
    },

    // 签钥暂不可得：不再签新名，也不能回报；已签出的记录留待补认。
    takeKeyOffline() {
      available = false;
      return { type: 'key-offline', cell, generation };
    },

    bringKeyOnline() {
      available = true;
      return { type: 'key-online', cell, generation };
    },

    retire() {
      available = false;
      return { type: 'retired', cell, generation };
    },

    // 本工位无法按已验收请求签名时如实回报，不静默吞掉。
    reportUnsignable(requestId, reason) {
      accepted.delete(requestId);
      rejected.push({ requestId, reason });
      return { type: 'rejected', requestId, reason };
    },

    dump() {
      return {
        cell,
        generation,
        available,
        publicKey: key.publicPem,
        accepted: [...accepted.values()].map((request) => ({ ...request, binding: { ...request.binding } })),
        signed: [...signed.values()],
        delivered: [...delivered.values()],
        lost: [...lost],
        rejected: [...rejected],
      };
    },
  };
}

module.exports = {
  createCell,
  generateKeyPair,
  loadKeyPair,
  signingPayload,
  publicBinding,
};
