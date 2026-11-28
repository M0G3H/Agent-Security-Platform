let apiKey = "";

document.querySelector("#apiKeyButton").addEventListener("click", async () => {
  const enteredKey = window.prompt("Enter your API key:");
  if (enteredKey === null) return;

  const key = enteredKey.trim();

  if (!key) {
    document.querySelector("#notice").textContent =
      "Enter a valid API key to connect.";
    return;
  }

  try {
    const response = await fetch("/api/v1/auth/session", {
      method: "POST",
      headers: {
        "X-API-Key": key
      }
    });

    if (!response.ok) {
      document.querySelector("#notice").textContent =
        "Authentication failed. Check your API key.";
      return;
    }

    await loadDashboardData();
  } catch (error) {
    document.querySelector("#notice").textContent =
      "API request failed. Check the browser Console.";
    console.error("Login or dashboard request failed:", error);
  }
});



// ADD THE LOGOUT HANDLER HERE
document.querySelector("#logoutButton").addEventListener("click", async () => {
  try {
    const response = await fetch("/api/v1/auth/logout", {
      method: "POST"
    });

    if (!response.ok) {
      document.querySelector("#notice").textContent =
        "Logout failed. Please try again.";
      return;
    }

    document.querySelector("#notice").textContent =
      "Logged out. Enter your API key to reconnect.";
  } catch (_) {
    document.querySelector("#notice").textContent =
      "Could not reach the API to log out.";
  }
});



const sampleScans = [
  {id:"#24",target:"demo-mcp.local",type:"MCP Scan",severity:"High",status:"Completed",time:"2m ago"},
  {id:"#23",target:"api.internal",type:"MCP Scan",severity:"Medium",status:"Completed",time:"12m ago"},
  {id:"#22",target:"demo-mcp.local",type:"Policy Check",severity:"Low",status:"Completed",time:"1h ago"},
  {id:"#21",target:"api.internal",type:"MCP Scan",severity:"Critical",status:"Failed",time:"2h ago"},
  {id:"#20",target:"test.local",type:"Promptfoo",severity:"Medium",status:"Completed",time:"3h ago"}
];
const severities = [
  {name:"Critical",count:2,desc:"Prompt injection, data exfiltration"},
  {name:"High",count:5,desc:"Unrestricted tool access, SSRF"},
  {name:"Medium",count:8,desc:"Information disclosure, weak policy"},
  {name:"Low",count:6,desc:"Configuration issues, missing headers"}
];
function renderScans(){
  document.querySelector("#scanRows").innerHTML = sampleScans.map(s=>`<tr><td>${s.id}</td><td>${s.target}</td><td>${s.type}</td><td><span class="severity-pill sev-${s.severity.toLowerCase()}">${s.severity}</span></td><td><span class="status-pill status-${s.status.toLowerCase()}">${s.status}</span></td><td>${s.time}</td></tr>`).join("");
  document.querySelector("#severityRows").innerHTML = severities.map(s=>`<div class="severity-row"><span class="severity-badge ${s.name.toLowerCase()}">${s.name==="Critical"?"×":s.count}</span><span class="severity-name">${s.name}</span><strong class="severity-count">${s.count}</strong><span class="severity-desc">${s.desc}</span></div>`).join("");
}
function renderChart(){
 const svg=document.querySelector("#activityChart");
 const days=["Oct 19","Oct 20","Oct 21","Oct 22","Oct 23","Oct 24","Oct 25","Oct 26"];
 const series=[
  {name:"Completed",values:[11,10.4,11.1,14.8,12.9,17.2,16.5,18.1],color:"#00d0ae",fill:"#00d0ae"},
  {name:"Running",values:[4,5.8,4.8,7.7,5.7,7.8,9.2,7.8],color:"#1684ff",fill:"#1684ff"},
  {name:"Failed",values:[1,2.5,1,2.5,1.9,2.5,2.1,2.0],color:"#ff4566",fill:"#ff4566"}
 ];
 const left=42,right=625,top=18,bottom=190;
 const x=i=>left+(right-left)*i/(days.length-1);
 const y=v=>bottom-(bottom-top)*v/20;
 let out="";
 for(let v=0;v<=20;v+=5){out+=`<line x1="${left}" y1="${y(v)}" x2="${right}" y2="${y(v)}" stroke="#183352" stroke-width="1"/><text x="27" y="${y(v)+4}" fill="#8aa8cf" font-size="10" text-anchor="end">${v}</text>`}
 days.forEach((d,i)=>{out+=`<line x1="${x(i)}" y1="${top}" x2="${x(i)}" y2="${bottom}" stroke="#102947" stroke-width="1"/><text x="${x(i)}" y="214" fill="#8aa8cf" font-size="9" text-anchor="middle">${d}</text>`});
 series.forEach(s=>{const pts=s.values.map((v,i)=>`${x(i)},${y(v)}`).join(" ");const area=`${x(0)},${bottom} ${pts} ${x(days.length-1)},${bottom}`;out+=`<polygon points="${area}" fill="${s.fill}" opacity=".08"/><polyline points="${pts}" fill="none" stroke="${s.color}" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"/>`;s.values.forEach((v,i)=>out+=`<circle cx="${x(i)}" cy="${y(v)}" r="3" fill="${s.color}"/>`)});
 svg.innerHTML=out;
}
const descriptions={
 "Dashboard":"Overview of your AI security platform",
 "Scans":"Review scan jobs and normalized findings",
 "Policies":"Manage policy evaluations and enforcement outcomes",
 "Data Flow":"Inspect recorded tool calls and data-flow events",
 "Tests":"Review security test executions and results",
 "Evidence":"Browse evidence associated with security jobs",
 "Reports":"Review activity and generate reports",
 "Settings":"Configure local platform preferences"
};

function setView(view) {
  document.querySelectorAll(".nav-item").forEach(b =>
    b.classList.toggle("active", b.dataset.view === view)
  );

  document.querySelector("#pageTitle").textContent = view;
  document.querySelector("#pageDescription").textContent =
    descriptions[view] || "AI Security Platform";

  const notice = document.querySelector("#notice");

  if (view === "Dashboard") {
    notice.textContent =
      "Prototype mode: values below are sample data, not live scan results.";
  } else {
    notice.textContent =
      `${view} view preview: navigation is active; live data and actions will be connected when the backend is implemented.`;
  }

  if (view === "Policies") {
    loadPolicyEvaluations();
  }

  if (view !== "Dashboard") {
    const panelMap = {
      "Scans": ".middle-panels",
      "Policies": ".compliance-panel",
      "Data Flow": ".top-panels",
      "Tests": ".middle-panels",
      "Evidence": ".evidence-panel",
      "Reports": ".recent-panel",
      "Settings": ".system-panel"
    };

    const target = document.querySelector(panelMap[view] || ".stats-grid");

    if (target) {
      target.scrollIntoView({ behavior: "smooth", block: "center" });
    }
  }
}

document.querySelectorAll("[data-view]").forEach(el=>el.addEventListener("click",()=>setView(el.dataset.view)));
document.querySelector("#targetSelect").addEventListener("change",e=>{
 document.querySelector("#notice").textContent=`Selected target: ${e.target.value}. This prototype still displays sample data; live target execution is not connected.`;
});
document.querySelector("#themeHint").addEventListener("click",()=>{document.querySelector("#notice").textContent="The interface is designed for local offline use. Live network isolation must be enforced by deployment configuration."});
const now=new Date();document.querySelector("#dateText").textContent=now.toLocaleDateString(undefined,{year:"numeric",month:"short",day:"numeric"})+"  "+now.toLocaleTimeString(undefined,{hour:"2-digit",minute:"2-digit"});

async function loadDashboardData() {
  try {
    const response = await fetch("/api/v1/dashboard", {
      credentials: "same-origin"
    });

    if (!response.ok) {
      throw new Error(`Dashboard API returned HTTP ${response.status}`);
    }

    const data = await response.json();

    document.querySelector("#notice").textContent =
      "Connected to FastAPI. Dashboard data is being served by the local API.";

    if (data.metrics) {
      document.querySelector("#totalJobs").textContent = data.metrics.total_jobs;
      document.querySelector("#completedJobs").textContent = data.metrics.completed_jobs;
      document.querySelector("#failedJobs").textContent = data.metrics.failed_jobs;
      document.querySelector("#runningJobs").textContent = data.metrics.running_jobs;
    }

    if (Array.isArray(data.recent_findings)) {
      sampleScans.splice(
        0,
        sampleScans.length,
        ...data.recent_findings.map(f => ({
          id: f.id,
          target: f.target,
          type: f.source,
          severity: f.severity,
          status: f.status,
          time: f.detected_at
        }))
      );

      renderScans();
    }

    if (Array.isArray(data.services)) {
      const allHealthy = data.services.every(s => s.status === "healthy");
      const health = document.querySelector(".healthy");

      if (health) {
        health.innerHTML =
          `<i></i> ${allHealthy ? "Core services healthy" : "Service attention required"}`;
        health.style.color = allHealthy ? "var(--teal)" : "var(--orange)";
      }
    }
  } catch (error) {
    document.querySelector("#notice").textContent =
      "Dashboard request failed. Check the browser Console.";
    console.error("Dashboard loading failed:", error);
  }
}


async function loadPolicyEvaluations() {
  const notice = document.querySelector("#notice");
  const container = document.querySelector("#policyEvaluations");
  const summary = document.querySelector("#policySummary");

  try {
    const response = await fetch("/api/v1/policies/evaluations", {
      credentials: "same-origin"
    });

    if (!response.ok) {
      throw new Error(`Policy API returned HTTP ${response.status}`);
    }

    const policies = await response.json();

    if (!Array.isArray(policies)) {
      throw new Error("Invalid policy API response");
    }

    const counts = {
      allowed: 0,
      warned: 0,
      denied: 0
    };

    policies.forEach(policy => {
      const decision = String(policy.decision || "").toLowerCase();

      if (["allow", "allowed"].includes(decision)) {
        counts.allowed++;
      } else if (["warn", "warned"].includes(decision)) {
        counts.warned++;
      } else if (["deny", "denied"].includes(decision)) {
        counts.denied++;
      }
    });

    const summaryItems = [
      { label: "Total", value: policies.length },
      { label: "Allowed", value: counts.allowed },
      { label: "Warned", value: counts.warned },
      { label: "Denied", value: counts.denied }
    ];

    summary.replaceChildren();

    summaryItems.forEach(entry => {
      const card = document.createElement("div");
      card.className = "policy-summary-item";

      const label = document.createElement("span");
      label.textContent = entry.label;

      const value = document.createElement("strong");
      value.textContent = String(entry.value);

      card.append(label, value);
      summary.appendChild(card);
    });

    container.replaceChildren();

    if (policies.length === 0) {
      const empty = document.createElement("p");
      empty.textContent = "No policy evaluations found.";
      container.appendChild(empty);
    } else {
      policies.forEach(policy => {
        const item = document.createElement("div");
        item.className = "policy-evaluation";

        const name = document.createElement("strong");
        name.textContent = policy.policy_name || "Unnamed policy";

        const decision = document.createElement("span");
        decision.className =
          `policy-decision ${String(policy.decision || "").toLowerCase()}`;
        decision.textContent =
          String(policy.decision || "unknown").toUpperCase();

        const target = document.createElement("p");
        target.textContent = `Target: ${policy.target || "N/A"}`;

        const reason = document.createElement("p");
        reason.textContent = policy.reason || "No reason provided.";

        const evaluatedAt = document.createElement("small");
        evaluatedAt.textContent = policy.evaluated_at
          ? `Evaluated: ${new Date(policy.evaluated_at).toLocaleString()}`
          : "Evaluation time unavailable";

        item.append(name, decision, target, reason, evaluatedAt);
        container.appendChild(item);
      });
    }

    notice.textContent =
      `Loaded ${policies.length} policy evaluation(s) from PostgreSQL.`;
  } catch (error) {
    notice.textContent = "Could not load policy evaluations from the API.";
    console.error("Policy evaluation loading failed:", error);

    summary.replaceChildren();
    container.replaceChildren();

    const message = document.createElement("p");
    message.textContent = "Unable to load policy evaluations.";
    container.appendChild(message);
  }
}

document
.querySelector("#refreshPoliciesButton")
.addEventListener("click", async () => {
  const button = document.querySelector("#refreshPoliciesButton");

  if (button.disabled) {
    return;
  }

  button.disabled = true;
  button.textContent = "Refreshing...";

  try {
    await loadPolicyEvaluations();
  } finally {
    button.disabled = false;
    button.textContent = "Refresh";
  }
});

renderScans();
renderChart();

async function restoreSession() {
  try {
    const response = await fetch("/api/v1/auth/session");

    if (response.ok) {
      await loadDashboardData();
    } else {
      document.querySelector("#notice").textContent =
        "Enter your API key using the 🔑 button to connect to FastAPI.";
    }
  } catch (_) {
    document.querySelector("#notice").textContent =
      "Cannot connect to the local API. Demo data may be displayed.";
  }
}

restoreSession();
