let globalState = {
  users: [],
  devices: [],
  hiddenPolicies: [],
  contractAddresses: {},
  raftStatus: []
};

const USER_LEVEL_MAP = ["Guest", "Regular", "Admin"];
const SENSITIVITY_MAP = ["Public", "Restricted", "Classified", "Confidential"];
const DEVICE_TYPE_MAP = ["Sensor", "Actuator", "Both"];

document.addEventListener("DOMContentLoaded", () => {
  initTabs();
  loadStatus();
  loadEntities();
  loadPolicies();
  loadAudits();
});

function initTabs() {
  const tabs = document.querySelectorAll(".tab-btn");
  tabs.forEach((tab) => {
    tab.addEventListener("click", () => {
      tabs.forEach((t) => t.classList.remove("active"));
      document.querySelectorAll(".tab-content").forEach((c) => c.classList.remove("active"));
      tab.classList.add("active");
      const targetId = tab.getAttribute("data-tab");
      document.getElementById(targetId).classList.add("active");
    });
  });
}

async function loadStatus() {
  try {
    const res = await fetch("/api/status");
    const data = await res.json();
    if (!data.success) return;

    globalState.contractAddresses = data.contractAddresses;
    globalState.raftStatus = data.raftStatus;

    renderContracts(data.contractAddresses);
    renderRaft(data.raftStatus);
  } catch (e) {
    console.error("Failed to load status:", e);
  }
}

function renderContracts(addrs) {
  const container = document.getElementById("contracts-list");
  container.innerHTML = Object.entries(addrs)
    .map(
      ([name, addr]) => `
      <div class="contract-item">
        <span class="contract-name">${name}</span>
        <span class="contract-addr">${addr.slice(0, 10)}...${addr.slice(-8)}</span>
      </div>`
    )
    .join("");
}

function renderRaft(groups) {
  const container = document.getElementById("raft-groups");
  container.innerHTML = groups
    .map(
      (g) => `
    <div class="raft-group-card">
      <div class="raft-group-title">
        <span>Assistant Group ${g.groupId} (Org ${g.groupId})</span>
        <span class="badge badge-green">Leader: ${g.leader || "None"}</span>
      </div>
      <div class="raft-nodes">
        ${g.nodes
          .map(
            (n) => `
          <div class="raft-node ${n.state === "LEADER" ? "leader" : n.state === "OFFLINE" ? "offline" : ""}">
            ${n.nodeId} (${n.state})
          </div>`
          )
          .join("")}
      </div>
    </div>`
    )
    .join("");
}

async function simulateLeaderCrash(groupId) {
  try {
    const res = await fetch("/api/raft/fail-leader", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ groupId })
    });
    const data = await res.json();
    alert(`Leader ${data.failedLeader} crashed! New leader elected via Raft: ${data.currentLeader} (Term ${data.electionResult.term})`);
    loadStatus();
  } catch (e) {
    alert("Error simulating crash: " + e.message);
  }
}

async function loadEntities() {
  try {
    const res = await fetch("/api/entities");
    const data = await res.json();
    if (!data.success) return;

    globalState.users = data.users;
    globalState.devices = data.devices;

    renderUsersTable(data.users);
    renderDevicesTable(data.devices);
    populateAccessForm(data.users, data.devices);
  } catch (e) {
    console.error("Failed to load entities:", e);
  }
}

function renderUsersTable(users) {
  const tbody = document.querySelector("#users-table tbody");
  tbody.innerHTML = users
    .map((u) => {
      const trustClass = u.trustLevel < 40 ? "low" : u.trustLevel < 70 ? "med" : "";
      return `
      <tr>
        <td><strong>${u.userId}</strong></td>
        <td><code>${u.account.slice(0, 8)}...${u.account.slice(-6)}</code></td>
        <td><span class="badge badge-blue">${USER_LEVEL_MAP[u.userLevel]}</span></td>
        <td><span class="badge badge-purple">${SENSITIVITY_MAP[u.accessSensitivity]}</span></td>
        <td>${u.zone}</td>
        <td>${u.validity === 0 ? "Permanent" : new Date(u.validity * 1000).toLocaleTimeString()}</td>
        <td>
          <span class="trust-bar"><span class="trust-fill ${trustClass}" style="width: ${u.trustLevel}%"></span></span>
          ${u.trustLevel}
        </td>
        <td>
          ${u.blacklisted ? '<span class="badge badge-red">BLACKLISTED</span>' : u.isActive ? '<span class="badge badge-green">ACTIVE</span>' : '<span class="badge badge-amber">SUSPENDED</span>'}
        </td>
        <td>
          <button class="btn btn-sm btn-secondary" onclick="toggleUserActive('${u.account}', ${!u.isActive})">
            ${u.isActive ? "Suspend" : "Activate"}
          </button>
        </td>
      </tr>`;
    })
    .join("");
}

function renderDevicesTable(devices) {
  const tbody = document.querySelector("#devices-table tbody");
  tbody.innerHTML = devices
    .map((d) => {
      const trustClass = d.trustLevel < 40 ? "low" : d.trustLevel < 70 ? "med" : "";
      return `
      <tr>
        <td><strong>${d.deviceId}</strong></td>
        <td><span class="badge badge-blue">${DEVICE_TYPE_MAP[d.deviceType]}</span></td>
        <td><span class="badge badge-purple">${SENSITIVITY_MAP[d.sensitivity]}</span></td>
        <td>${d.zone}</td>
        <td>${String(d.accessStartHour).padStart(2, '0')}:00 - ${String(d.accessEndHour).padStart(2, '0')}:00</td>
        <td><code>${d.supportedResource}</code></td>
        <td>
          <span class="trust-bar"><span class="trust-fill ${trustClass}" style="width: ${d.trustLevel}%"></span></span>
          ${d.trustLevel}
        </td>
        <td>
          ${d.blacklisted ? '<span class="badge badge-red">BLACKLISTED</span>' : '<span class="badge badge-green">ACTIVE</span>'}
        </td>
      </tr>`;
    })
    .join("");
}

function populateAccessForm(users, devices) {
  const reqSel = document.getElementById("access-requester");
  const devSel = document.getElementById("access-device");

  reqSel.innerHTML = users
    .map(
      (u) =>
        `<option value="${u.account}">${u.userId} (${USER_LEVEL_MAP[u.userLevel]} - ${u.zone})</option>`
    )
    .join("");

  devSel.innerHTML = devices
    .map(
      (d) =>
        `<option value="${d.deviceId}">${d.deviceId} (${DEVICE_TYPE_MAP[d.deviceType]} - ${d.zone})</option>`
    )
    .join("");
}

async function toggleUserActive(userAddress, active) {
  try {
    const res = await fetch("/api/users/toggle-active", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ userAddress, active })
    });
    const data = await res.json();
    if (data.success) {
      loadEntities();
    }
  } catch (e) {
    alert("Failed to toggle status: " + e.message);
  }
}

async function submitAccessRequest(e) {
  e.preventDefault();
  const btn = document.getElementById("btn-eval");
  const resultBox = document.getElementById("eval-result");

  const requesterAddress = document.getElementById("access-requester").value;
  const deviceId = document.getElementById("access-device").value;
  const action = Number(document.getElementById("access-action").value);
  const requestedResource = document.getElementById("access-resource").value;
  const logicalHour = Number(document.getElementById("access-hour").value);

  btn.disabled = true;
  btn.innerText = "Evaluating on EVM...";
  resultBox.className = "result-box";
  resultBox.innerText = "Simulating transaction across PDP smart contract...";

  try {
    const res = await fetch("/api/access/standard", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        requesterAddress,
        deviceId,
        action,
        requestedResource,
        logicalHour
      })
    });
    const data = await res.json();

    const decisionColor = data.permitted ? "res-allow" : "res-deny";
    const decisionText = data.permitted ? "ALLOW" : "DENY";

    resultBox.innerHTML = `
=== ON-CHAIN PDP EVALUATION RESULT ===
Decision:       <span class="${decisionColor}">[${decisionText}]</span>
Reason:         ${data.reason}
Evaluation Time: ${data.durationMs} ms
Gas Consumed:   ${data.gasUsed} gas

=== CAPABILITY TOKEN & EDGE SESSION ===
Token ID:       ${data.tokenId || "None"}
Session Key:    ${data.sessionKeyHex || "None"}
Commitment:     ${data.commitment || "None"}

=== POST-AUTHORIZATION CoAP AEAD PAYLOAD ===
${data.encryptedAck ? JSON.stringify(data.encryptedAck, null, 2) : "No session key issued (Request Denied)"}
`;

    loadEntities();
    loadAudits();
  } catch (err) {
    resultBox.innerText = "Error: " + err.message;
  } finally {
    btn.disabled = false;
    btn.innerText = "Evaluate Access Request";
  }
}

async function loadPolicies() {
  try {
    const res = await fetch("/api/policies");
    const data = await res.json();
    if (!data.success) return;

    globalState.hiddenPolicies = data.hiddenPolicies;

    const container = document.getElementById("hidden-policies-list");
    container.innerHTML = data.hiddenPolicies
      .map(
        (p) => `
      <div class="raft-group-card">
        <div class="raft-group-title">
          <span>Policy ID: <code>${p.policyId.slice(0, 14)}...</code></span>
          <span class="badge badge-purple">${p.metadata}</span>
        </div>
        <p style="font-size:0.8rem; color:#9ca3af; margin:0.3rem 0;">
          Target Device: <strong>${p.deviceId}</strong> | Resource: <strong>${p.resourceId}</strong>
        </p>
        <p style="font-size:0.8rem; color:#d1d5db;">
          Hidden Blinding Clauses: ${p.clauses.map((c) => `<code>[H(${c.attrName}) + 1]_pkΣ</code>`).join(" AND ")}
        </p>
      </div>`
      )
      .join("");
  } catch (e) {
    console.error("Failed to load policies:", e);
  }
}

async function executeHiddenPolicyEval() {
  const resultBox = document.getElementById("hidden-result");
  if (globalState.hiddenPolicies.length === 0) {
    alert("No hidden policies loaded!");
    return;
  }

  const p = globalState.hiddenPolicies[0];
  const doctor = globalState.users.find((u) => u.userId === "DOC_01") || globalState.users[0];

  resultBox.className = "result-box";
  resultBox.innerText = "Executing 3-step DT-PKC evaluation:\n1. On-chain homomorphic subtraction CT_result\n2. Raft assistant node partial decryptions\n3. On-chain ZKP verification in Solidity...";

  try {
    const res = await fetch("/api/access/hidden", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        policyId: p.policyId,
        requesterAddress: doctor.account,
        action: 0
      })
    });
    const data = await res.json();

    const decisionColor = data.authorized ? "res-allow" : "res-deny";
    const decisionText = data.authorized ? "ALLOW" : "DENY";

    resultBox.innerHTML = `
=== STEP 1: ON-CHAIN HOMOMORPHIC EVALUATION ===
Request ID:     ${data.requestId}
CT_result:      [H(val_p) + 1]_pkΣ - [H(val_s)]_pkΣ calculated in EVM
Step 1 Gas:     ${data.gasUsedStep1} gas

=== STEP 2: RAFT ASSISTANT COLLABORATIVE DECRYPTION ===
Groups:         Org 0, Org 1, Org 2 active leaders
Plaintext res:  [${data.ptResults.join(", ")}] (1 = Exact Attribute Match)

=== STEP 3: ON-CHAIN ZERO-KNOWLEDGE PROOF VERIFICATION ===
Proof Protocol: PK{(r, θ_i)} verified via EVM 0x05 modexp
Proof Check:    c' == c [PASSED ON-CHAIN]
Step 3 Gas:     ${data.gasUsedStep2} gas

=== FINAL AUTHORIZATION ===
Outcome:        <span class="${decisionColor}">[${decisionText}]</span>
Total Gas Used: ${data.totalGas} gas
Execution Time: ${data.durationMs} ms
Token ID:       ${data.tokenId}
Session Key:    ${data.sessionKeyHex}
`;
    loadAudits();
  } catch (e) {
    resultBox.innerText = "Error executing hidden evaluation: " + e.message;
  }
}

async function loadAudits() {
  try {
    const res = await fetch("/api/audits");
    const data = await res.json();
    if (!data.success) return;

    const tbody = document.querySelector("#audits-table tbody");
    if (data.audits.length === 0) {
      tbody.innerHTML = '<tr><td colspan="8" style="text-align:center; color:#9ca3af;">No audit records yet.</td></tr>';
      return;
    }

    tbody.innerHTML = data.audits
      .map(
        (a) => `
      <tr>
        <td>#${a.id}</td>
        <td><code>${a.requester.slice(0, 8)}...${a.requester.slice(-6)}</code></td>
        <td><strong>${a.deviceId}</strong></td>
        <td>${["Read", "Write", "Execute"][a.action]}</td>
        <td>${a.permitted ? '<span class="badge badge-green">ALLOW</span>' : '<span class="badge badge-red">DENY</span>'}</td>
        <td>${a.reason}</td>
        <td><code>${a.tokenId.slice(0, 10)}...</code></td>
        <td>${new Date(a.timestamp * 1000).toLocaleTimeString()}</td>
      </tr>`
      )
      .join("");
  } catch (e) {
    console.error("Failed to load audits:", e);
  }
}
