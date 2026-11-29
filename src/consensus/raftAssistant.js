const { ZKPProver } = require("../crypto/zkp");

/**
 * Raft-like Assistant Node Consensus & Decryption Coordinator (Wu et al. Paper 1)
 *
 * Implements:
 * - Assistant Groups (M organizations, each having X nodes).
 * - Raft state machine: Follower, Candidate, Leader.
 * - Heartbeat generation & election timeout simulation.
 * - Leader failover & election voting.
 * - Collaborative partial decryption WT^(i) & ZKP generation across active group leaders.
 * - Leader of Org 1 collects partial decryptions, aggregates WT, and prepares on-chain payload.
 */

const NodeState = {
  FOLLOWER: "FOLLOWER",
  CANDIDATE: "CANDIDATE",
  LEADER: "LEADER",
  OFFLINE: "OFFLINE"
};

class AssistantNode {
  constructor(groupId, nodeId, dtpkcGroupKey) {
    this.groupId = groupId;
    this.nodeId = nodeId;
    this.keyPair = dtpkcGroupKey; // { groupId, theta_i, h_i }
    this.state = NodeState.FOLLOWER;
    this.currentTerm = 0;
    this.votedFor = null;
    this.lastHeartbeat = Date.now();
  }

  receiveHeartbeat(leaderId, term) {
    if (this.state === NodeState.OFFLINE) return false;
    if (term >= this.currentTerm) {
      this.currentTerm = term;
      this.state = NodeState.FOLLOWER;
      this.lastHeartbeat = Date.now();
      return true;
    }
    return false;
  }

  requestVote(candidateId, candidateTerm) {
    if (this.state === NodeState.OFFLINE) return false;
    if (candidateTerm > this.currentTerm) {
      this.currentTerm = candidateTerm;
      this.state = NodeState.FOLLOWER;
      this.votedFor = null;
    }
    if (candidateTerm === this.currentTerm && (this.votedFor === null || this.votedFor === candidateId)) {
      this.votedFor = candidateId;
      this.lastHeartbeat = Date.now();
      return true;
    }
    return false;
  }

  partialDecryptAndProve(params, ciphertext) {
    if (this.state !== NodeState.LEADER) {
      throw new Error(`Node ${this.nodeId} in group ${this.groupId} is not the LEADER`);
    }
    const T2 = ciphertext.T2;
    // WT^(i) = (T2)^{theta_i} mod N^2
    const WTi = params.dtpkc.partialDecrypt(T2, this.keyPair.theta_i);
    // ZKP proof = (challengeHex, r1, r2, ...)
    const proof = ZKPProver.generateProof(params, this.keyPair, ciphertext, WTi);
    return {
      groupId: this.groupId,
      nodeId: this.nodeId,
      WTi,
      proof
    };
  }
}

class AssistantGroup {
  constructor(groupId, groupKey, nodeCount = 3) {
    this.groupId = groupId;
    this.groupKey = groupKey;
    this.nodes = [];
    for (let i = 0; i < nodeCount; i++) {
      this.nodes.push(new AssistantNode(groupId, `org${groupId}-node${i}`, groupKey));
    }
    // Set first node as initial leader
    this.nodes[0].state = NodeState.LEADER;
  }

  getLeader() {
    return this.nodes.find((n) => n.state === NodeState.LEADER) || null;
  }

  failLeader() {
    const leader = this.getLeader();
    if (leader) {
      leader.state = NodeState.OFFLINE;
      return leader;
    }
    return null;
  }

  recoverNode(nodeId) {
    const node = this.nodes.find((n) => n.nodeId === nodeId);
    if (node) {
      node.state = NodeState.FOLLOWER;
      node.lastHeartbeat = Date.now();
    }
  }

  runElection() {
    const aliveNodes = this.nodes.filter((n) => n.state !== NodeState.OFFLINE);
    if (aliveNodes.length === 0) {
      throw new Error(`No alive nodes in assistant group ${this.groupId}`);
    }

    // Pick candidate (e.g. first follower)
    const candidate = aliveNodes.find((n) => n.state !== NodeState.LEADER) || aliveNodes[0];
    candidate.state = NodeState.CANDIDATE;
    candidate.currentTerm += 1;
    candidate.votedFor = candidate.nodeId;

    let votes = 1;
    for (const node of aliveNodes) {
      if (node.nodeId === candidate.nodeId) continue;
      const granted = node.requestVote(candidate.nodeId, candidate.currentTerm);
      if (granted) votes++;
    }

    const majority = Math.floor(aliveNodes.length / 2) + 1;
    if (votes >= majority) {
      candidate.state = NodeState.LEADER;
      // Demote others
      for (const node of aliveNodes) {
        if (node.nodeId !== candidate.nodeId) {
          node.state = NodeState.FOLLOWER;
        }
      }
      return {
        success: true,
        newLeader: candidate.nodeId,
        term: candidate.currentTerm,
        votes,
        totalNodes: aliveNodes.length
      };
    }
    return {
      success: false,
      votes,
      majority
    };
  }
}

class CoalitionDecryptionCoordinator {
  /**
   * @param {DTPKC} dtpkcInstance
   * @param {number} nodesPerGroup
   */
  constructor(dtpkcInstance, nodesPerGroup = 3) {
    this.dtpkc = dtpkcInstance;
    this.groups = [];
    for (let i = 0; i < dtpkcInstance.numGroups; i++) {
      this.groups.push(new AssistantGroup(i, dtpkcInstance.assistantKeys[i], nodesPerGroup));
    }
  }

  /**
   * Collaboratively decrypts an array of ciphertexts (clauses) using the active leaders
   * of all M assistant groups, generating ZKPs for every group and aggregating WT.
   *
   * @param {Array<{ T1, T2, r }>} ciphertexts
   * @param {number} byteLen - Byte length of N^2
   */
  collaborativeDecrypt(ciphertexts, byteLen) {
    const params = {
      dtpkc: this.dtpkc,
      g: this.dtpkc.g,
      N2: this.dtpkc.N2,
      byteLen
    };

    const numClauses = ciphertexts.length;
    const numGroups = this.groups.length;

    const wtPerClausePerGroup = [];
    const challenges = [];
    const r2s = [];
    const ptResults = [];
    const aggregatedWTs = [];

    for (let k = 0; k < numClauses; k++) {
      const c = ciphertexts[k];
      const clauseWTs = [];
      const clauseChallenges = [];
      const clauseR2s = [];

      for (let g = 0; g < numGroups; g++) {
        let leader = this.groups[g].getLeader();
        if (!leader) {
          // Trigger election if leader died
          this.groups[g].runElection();
          leader = this.groups[g].getLeader();
        }

        const res = leader.partialDecryptAndProve(params, c);
        clauseWTs.push(res.WTi);
        clauseChallenges.push(res.proof.challengeHex);
        clauseR2s.push(res.proof.r2);
      }

      // Aggregate WT for this clause
      const wt = this.dtpkc.aggregateWT(clauseWTs);
      aggregatedWTs.push(wt);

      // Decrypt plaintext m = L(T1 * WT^-1 mod N^2)
      const pt = this.dtpkc.decryptWithWT(c.T1, wt);
      ptResults.push(pt);

      wtPerClausePerGroup.push(clauseWTs);
      challenges.push(clauseChallenges);
      r2s.push(clauseR2s);
    }

    return {
      wtPerClausePerGroup,
      challenges,
      r2s,
      ptResults,
      aggregatedWTs
    };
  }

  getGroupStatus() {
    return this.groups.map((g) => ({
      groupId: g.groupId,
      leader: g.getLeader() ? g.getLeader().nodeId : null,
      nodes: g.nodes.map((n) => ({
        nodeId: n.nodeId,
        state: n.state,
        term: n.currentTerm
      }))
    }));
  }
}

module.exports = {
  AssistantNode,
  AssistantGroup,
  CoalitionDecryptionCoordinator,
  NodeState
};
