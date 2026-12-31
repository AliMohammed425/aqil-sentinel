'use strict';
const groups={Workspace:[['Overview',1],['Image Inventory',8],['Scan Center',9],['CIS Assessments',10],['Vulnerabilities',11],['CVE Intelligence',11]],Remediation:[['AI Analyst',13],['Approvals',14],['Image Factory',15],['Deployment',19]],Governance:[['Compliance Frameworks',20],['Evidence Library',21],['Monitoring',22],['Development Roadmap',1]],Administration:[['Identity & Access',2],['Local Users',2],['Data & Evidence Storage',3],['MCP Gateway',4],['Infrastructure Integrations',5],['Scanner Management',9],['AI Model Setup',12]]};
const phases=['Project scope and architecture','Application foundation','Local authentication, SSO and RBAC','PostgreSQL backend','MCP Gateway','Infrastructure adapter framework','Public cloud integrations','Private cloud and on-premises','Image inventory and version management','Multi-scanner engine','CIS assessment engine','CVE Intelligence Center','AI Model Gateway','AI Security Agent','Human approval engine','Container Image Factory','Multi-cloud VM Image Factory','Database and software hardening','Validation and rescanning','Release and deployment','Compliance engine','Evidence and reporting','Continuous monitoring','AI governance and risk','Integration and security testing','Pilot and production deployment'];
const nav=document.querySelector('#nav'), content=document.querySelector('#content');
for(const [group,items] of Object.entries(groups)){const h=document.createElement('h3');h.textContent=group;nav.append(h);for(const [name,phase] of items){const b=document.createElement('button');b.textContent=name;b.addEventListener('click',()=>show(name,phase));nav.append(b);}}
function show(name,phase){for(const b of nav.querySelectorAll('button')){if(b.textContent===name)b.setAttribute('aria-current','page');else b.removeAttribute('aria-current');}content.replaceChildren();const h=document.createElement('h1');h.textContent=name;content.append(h);if(name==='Overview'){content.insertAdjacentHTML('beforeend','<p>Application foundation · real service health, no simulated security findings.</p><div class="notice">Phase 0 approved. Phase 1 is available for review. Authentication, infrastructure and security operations are locked.</div><div class="grid"><article class="card"><h2>API health</h2><div id="health" class="metric">Checking…</div></article><article class="card"><h2>Database readiness</h2><div id="db" class="metric">Checking…</div></article><article class="card"><h2>Application version</h2><div id="version" class="metric">Checking…</div></article></div><article class="card"><h2>Service verification</h2><p id="status">Checking service status…</p><button id="refresh" class="primary">Refresh status</button> <a href="/openapi.json">OpenAPI contract</a></article>');document.querySelector('#refresh').onclick=refresh;refresh();}else if(name==='Development Roadmap'){const box=document.createElement('article');box.className='card steps';phases.forEach((p,i)=>{const row=document.createElement('div');row.className='step';const label=document.createElement('span');label.textContent=`${String(i).padStart(2,'0')} · ${p}`;const s=document.createElement('span');s.textContent=i===0?'Approved':i===1?'Awaiting review':'Locked';s.className=i===0?'good':'muted';row.append(label,s);box.append(row);});content.append(box);}else{const box=document.createElement('article');box.className='card';const title=document.createElement('h2');title.textContent=`Phase ${phase} · ${phases[phase]}`;const p=document.createElement('p');p.textContent='This module is intentionally locked until the preceding development phases are approved. No operational actions or stored asset data are available in Phase 1.';box.append(title,p);content.append(box);}}
let activeRefresh;
async function refresh() {
    activeRefresh?.abort();
    activeRefresh = new AbortController();
    const {signal} = activeRefresh;
    const endpoints = [
        ['health', 'health', x => x.status === 'ok' ? 'Online' : 'Unavailable'],
        ['db', 'ready', x => x.status === 'ready' ? 'Ready' : x.database === 'not_configured' ? 'Not configured' : 'Not ready'],
        ['version', 'version', x => x.version || 'Unavailable'],
        ['status', 'status', x => x.operations_enabled === false ? 'Security operations disabled · approval gate active' : x.operations_enabled === true ? 'Operations enabled' : 'Unavailable']
    ];
    await Promise.all(endpoints.map(async ([id, path, format]) => {
        const element = document.getElementById(id);
        element.textContent = 'Checking…';
        try {
            const response = await fetch('/api/v1/' + path, {cache: 'no-store', signal});
            const data = await response.json();
            const notReady = path === 'ready' && response.status === 503 && data.status === 'not_ready';
            if (!response.ok && !notReady) throw Error();
            if (!signal.aborted) element.textContent = format(data);
        } catch {
            if (!signal.aborted) element.textContent = 'Unavailable';
        }
    }));
}
show('Overview',1);
