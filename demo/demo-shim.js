(function () {
  'use strict';

  const nativeFetch = window.fetch.bind(window);

  // Load real embedded OWASP CRS 4.31.0 catalog + real embedded tuning packs.
  let catalogData = { crs_version: '4.31.0', rules: [], packs: [] };
  const catalogReady = nativeFetch('crs-catalog.json')
    .then(r => (r.ok ? r.json() : catalogData))
    .then(d => {
      if (d && Array.isArray(d.rules)) catalogData = d;
      syncTuningRulesFromRaw();
      return catalogData;
    })
    .catch(() => catalogData);

  const nowMs = () => Date.now();
  const isoAgo = mins => new Date(nowMs() - mins * 60000).toISOString();
  const isoDaysAgo = days => new Date(nowMs() - days * 86400000).toISOString();
  const isoDaysFromNow = days => new Date(nowMs() + days * 86400000).toISOString();

  function parseSecLangBlocks(text) {
    const out = [];
    if (!text) return out;
    const lines = String(text).replace(/\r\n/g, '\n').split('\n');
    let curPackId = '';
    let curPackVer = '';
    let buf = [];
    let comments = [];

    function flush() {
      if (!buf.length) return;
      const seclang = buf.join('\n').trim();
      buf = [];
      if (!seclang) return;
      const idM = seclang.match(/\bid:(\d+)/i);
      const id = idM ? parseInt(idM[1], 10) : 0;
      const phM = seclang.match(/\bphase:(\d+)/i);
      const phase = phM ? parseInt(phM[1], 10) : 1;
      let kind = 'Custom';
      if (/^SecRuleRemove/i.test(seclang)) kind = 'Removal';
      else if (/ctl:rule(Remove|Engine=Off)/i.test(seclang)) kind = 'Exclusion';
      else if (/\bdeny\b/i.test(seclang)) kind = 'Blocking';
      const summary = comments.length
        ? comments[0]
        : (id ? ('Rule #' + id) : seclang.slice(0, 72));
      comments = [];
      out.push({
        id,
        source: curPackId ? 'pack' : 'custom',
        pack_id: curPackId || undefined,
        pack_version: curPackVer || undefined,
        phase,
        kind,
        summary,
        seclang,
      });
    }

    for (let i = 0; i < lines.length; i++) {
      const line = lines[i];
      const trimmed = line.trim();
      const beginM = trimmed.match(/^#\s*BEGIN leafmark tuning pack:\s*([^\s]+)(?:\s+(v\d+))?/i);
      if (beginM) {
        flush();
        comments = [];
        curPackId = beginM[1];
        curPackVer = beginM[2] || '';
        continue;
      }
      if (/^#\s*END leafmark tuning pack:/i.test(trimmed)) {
        flush();
        comments = [];
        curPackId = '';
        curPackVer = '';
        continue;
      }
      if (!trimmed) {
        if (buf.length && !/\bchain\b/i.test(buf[buf.length - 1])) flush();
        if (!buf.length) comments = [];
        continue;
      }
      if (trimmed.startsWith('#')) {
        if (buf.length) flush();
        const c = trimmed.replace(/^#\s*/, '').trim();
        if (c) comments.push(c);
        continue;
      }
      if (/^(SecRule|SecRuleRemove|SecRuleUpdate|SecAction)/i.test(trimmed)) {
        const prevChained = buf.length && /\bchain\b/i.test(buf[buf.length - 1]);
        if (buf.length && !prevChained) flush();
        buf.push(line);
      } else if (buf.length) {
        buf.push(line);
      }
    }
    flush();
    return out;
  }

  function validateSecLang(rule) {
    const trimmed = String(rule || '').trim();
    if (!trimmed) return 'Rule text is empty.';
    if (!/^(SecRule|SecRuleRemoveById|SecRuleRemoveByTag|SecRuleUpdateTargetById|SecRuleUpdateTargetByTag|SecAction)/im.test(trimmed)) {
      return 'Expected a valid SecLang directive (SecRule, SecRuleRemoveById, etc.).';
    }
    if (/^SecRule\b/im.test(trimmed) && !/\bid:\d+/i.test(trimmed)) {
      return 'SecRule directives must specify a unique id:<number>.';
    }
    return '';
  }

  function parseRuleId(rule) {
    const m = String(rule || '').match(/\bid:(\d+)/i);
    return m ? parseInt(m[1], 10) : 0;
  }

  function createDemoDB(initialRole) {
    const defaultTuning = [
      '# Custom bypass for local Prometheus health scrapes on 127.0.0.1',
      'SecRule REMOTE_ADDR "@ipMatch 127.0.0.1" "id:10100,phase:1,pass,nolog,chain"',
      '  SecRule REQUEST_FILENAME "@streq /metrics" "ctl:ruleEngine=Off"',
      '',
    ].join('\n');

    return {
      instanceRole: initialRole || 'inline', // 'inline' | 'advisor'
      wafMode: 'block', // 'observe' | 'block'
      llmMode: 'manual', // 'off' | 'manual' | 'auto' | 'autopromote'
      llmSettings: {
        configured: true,
        disabled: false,
        byok: true,
        managed: false,
        provider: 'mistral',
        base_url: 'https://api.eu.mistral.ai/v1',
        model: 'mistral-small-latest',
        has_key: true,
      },
      requestsSeen: 48920,
      requestsBlocked: 312,
      requestsWouldBlock: 19,
      requestsFlagged: 331,
      llmAnalyses: 18,
      nextPromotedId: 90002,
      tuningSource: defaultTuning,
      installedPacks: {},
      tuningRules: [],

      promoted: [
        {
          id: 90001,
          time: isoDaysAgo(74),
          source: 'manual',
          kind: 'exclusion',
          state: 'enforcing',
          attack_type: 'protocol-enforcement',
          confidence: 0.94,
          note: 'Legacy CSV import route — 0 hits over last 74 days',
          rule: 'SecRule REQUEST_FILENAME "@beginsWith /legacy-import" "id:90001,phase:1,pass,nolog,ctl:ruleRemoveById=920350"',
        },
      ],

      events: [
        {
          capture: {
            request: {
              id: 'req-920420-nextjs',
              timestamp: isoAgo(2),
              method: 'POST',
              host: 'backoffice.acme-shop.eu',
              path: '/backoffice/photos',
              query: '',
              client_ip: '85.242.18.91',
            },
            verdict: {
              blocked: true,
              would_block: false,
              matched_rules: [
                {
                  id: 920420,
                  phase: 1,
                  severity: 2,
                  message: 'Request content type is not allowed by policy',
                  matched: [
                    { variable: 'REQUEST_HEADERS', key: 'Content-Type', value: 'text/plain;charset=UTF-8' },
                    { variable: 'REQUEST_HEADERS', key: 'Next-Action', value: '40a8b1c2d3e4f9' },
                  ],
                  tags: ['application-multi', 'language-multi', 'platform-multi', 'attack-protocol', 'OWASP_CRS', 'paranoia-level/1'],
                },
              ],
            },
            features: {
              suspicion_score: 0.72,
              max_arg_entropy: 3.12,
              has_sql_keyword: false,
              has_script_tag: false,
              has_path_traversal: false,
              has_encoded_artifact: false,
            },
          },
          analysis: {
            verdict: 'benign',
            attack_type: 'none',
            confidence: 0.96,
            reasoning: 'Next.js App Router Server Action POST sending serialized arguments with Content-Type: text/plain;charset=UTF-8 and a Next-Action header. Scope exclusion to POST requests with both headers.',
            rule: 'SecRule REQUEST_FILENAME "@beginsWith /backoffice/photos" "id:90002,phase:1,pass,nolog,t:normalisePath,ctl:ruleRemoveTargetById=920420;REQUEST_HEADERS:Content-Type"',
          },
        },
        {
          capture: {
            request: {
              id: 'req-942100-sqli',
              timestamp: isoAgo(4),
              method: 'GET',
              host: 'api.acme-shop.eu',
              path: '/api/v1/search',
              query: "q=' OR 1=1 --",
              client_ip: '185.220.101.44',
            },
            verdict: {
              blocked: true,
              would_block: false,
              matched_rules: [
                {
                  id: 942100,
                  phase: 2,
                  severity: 2,
                  message: 'SQL Injection Attack Detected via libinjection',
                  matched: [
                    { variable: 'ARGS', key: 'q', value: "' OR 1=1 --" },
                  ],
                  tags: ['attack-sqli', 'OWASP_CRS', 'capec/1000/152/248/66', 'paranoia-level/1'],
                },
              ],
            },
            features: {
              suspicion_score: 0.98,
              max_arg_entropy: 2.84,
              has_sql_keyword: true,
              has_script_tag: false,
              has_path_traversal: false,
              has_encoded_artifact: false,
            },
          },
          analysis: {
            verdict: 'malicious',
            attack_type: 'sqli',
            confidence: 0.99,
            reasoning: 'Boolean tautology SQL injection probe targeting the search query parameter from an automated python-requests client. Keep CRS 942100 blocking.',
            rule: '',
          },
        },
        {
          capture: {
            request: {
              id: 'req-941160-cms',
              timestamp: isoAgo(7),
              method: 'POST',
              host: 'backoffice.acme-shop.eu',
              path: '/backoffice/posts',
              query: '',
              client_ip: '85.242.18.91',
            },
            verdict: {
              blocked: true,
              would_block: false,
              matched_rules: [
                {
                  id: 941160,
                  phase: 2,
                  severity: 2,
                  message: 'NoScript XSS InjectionChecker: HTML Injection',
                  matched: [
                    { variable: 'ARGS', key: 'content', value: '<p>Spring launch</p><img src="/logo.png" alt="Logo">' },
                  ],
                  tags: ['attack-xss', 'OWASP_CRS', 'capec/1000/152/242', 'paranoia-level/1'],
                },
              ],
            },
            features: {
              suspicion_score: 0.91,
              max_arg_entropy: 4.18,
              has_sql_keyword: false,
              has_script_tag: false,
              has_path_traversal: false,
              has_encoded_artifact: false,
            },
          },
          analysis: {
            verdict: 'benign',
            attack_type: 'none',
            confidence: 0.94,
            reasoning: 'Authenticated backoffice editor saving HTML rich text with a local image tag in ARGS:content. Exclude only ARGS:content on /backoffice/posts.',
            rule: 'SecRule REQUEST_FILENAME "@streq /backoffice/posts" "id:90003,phase:1,pass,nolog,t:normalisePath,ctl:ruleRemoveTargetById=941160;ARGS:content"',
          },
        },
        {
          capture: {
            request: {
              id: 'req-942190-graphql',
              timestamp: isoAgo(11),
              method: 'POST',
              host: 'api.acme-shop.eu',
              path: '/graphql',
              query: '',
              client_ip: '213.30.14.205',
            },
            verdict: {
              blocked: true,
              would_block: false,
              matched_rules: [
                {
                  id: 942190,
                  phase: 2,
                  severity: 2,
                  message: 'Detects MSSQL code execution and information gathering attempts',
                  matched: [
                    { variable: 'REQUEST_BODY', key: '', value: '{"query":"query { orders(limit: 20) { id status total } }"}' },
                  ],
                  tags: ['attack-sqli', 'OWASP_CRS', 'paranoia-level/1'],
                },
              ],
            },
            features: {
              suspicion_score: 0.83,
              max_arg_entropy: 3.92,
              has_sql_keyword: true,
              has_script_tag: false,
              has_path_traversal: false,
              has_encoded_artifact: false,
            },
          },
          analysis: null,
        },
        {
          capture: {
            request: {
              id: 'req-911100-rest',
              timestamp: isoAgo(15),
              method: 'DELETE',
              host: 'api.acme-shop.eu',
              path: '/api/v1/sessions/9f2a',
              query: '',
              client_ip: '94.62.118.12',
            },
            verdict: {
              blocked: true,
              would_block: false,
              matched_rules: [
                {
                  id: 911100,
                  phase: 1,
                  severity: 2,
                  message: 'Method is not allowed by policy',
                  matched: [{ variable: 'REQUEST_METHOD', key: '', value: 'DELETE' }],
                  tags: ['attack-protocol', 'OWASP_CRS', 'paranoia-level/1'],
                },
              ],
            },
            features: { suspicion_score: 0.65, max_arg_entropy: 0 },
          },
          analysis: null,
        },
        {
          capture: {
            request: {
              id: 'req-932130-chunk',
              timestamp: isoAgo(18),
              method: 'GET',
              host: 'app.acme-shop.eu',
              path: '/_next/static/chunks/app_[locale]_page_tsx_8c1a.js',
              query: '',
              client_ip: '193.136.44.8',
            },
            verdict: {
              blocked: false,
              would_block: true,
              matched_rules: [
                {
                  id: 932130,
                  phase: 2,
                  severity: 2,
                  message: 'Remote Command Execution: Unix Shell Expression Found',
                  matched: [{ variable: 'REQUEST_FILENAME', key: '', value: '/_next/static/chunks/app_[locale]_page_tsx_8c1a.js' }],
                  tags: ['attack-rce', 'OWASP_CRS', 'paranoia-level/1'],
                },
              ],
            },
            features: { suspicion_score: 0.74, max_arg_entropy: 3.4 },
          },
          analysis: {
            verdict: 'benign',
            attack_type: 'none',
            confidence: 0.98,
            reasoning: 'Next.js App Router chunk filename containing dynamic [locale] brackets. Install the verified Next.js tuning pack under Rules → Tuning packs.',
            rule: '',
          },
        },
        {
          capture: {
            request: {
              id: 'req-930130-env',
              timestamp: isoAgo(21),
              method: 'GET',
              host: 'app.acme-shop.eu',
              path: '/.env',
              query: '',
              client_ip: '45.155.205.88',
            },
            verdict: {
              blocked: true,
              would_block: false,
              matched_rules: [
                {
                  id: 930130,
                  phase: 1,
                  severity: 2,
                  message: 'Restricted File Access Attempt',
                  matched: [{ variable: 'REQUEST_FILENAME', key: '', value: '/.env' }],
                  tags: ['attack-lfi', 'OWASP_CRS', 'paranoia-level/1'],
                },
              ],
            },
            features: { suspicion_score: 0.95, has_path_traversal: false, max_arg_entropy: 1.9 },
          },
          analysis: {
            verdict: 'malicious',
            attack_type: 'scanner',
            confidence: 0.99,
            reasoning: 'Automated credential scanner probing /.env. Zero legitimate baseline traffic on this path.',
            rule: '',
          },
        },
        {
          capture: {
            request: {
              id: 'req-930110-lfi',
              timestamp: isoAgo(24),
              method: 'GET',
              host: 'api.acme-shop.eu',
              path: '/api/v1/files',
              query: 'path=../../etc/passwd',
              client_ip: '185.220.101.44',
            },
            verdict: {
              blocked: true,
              would_block: false,
              matched_rules: [
                {
                  id: 930110,
                  phase: 2,
                  severity: 2,
                  message: 'Path Traversal Attack (/../) or (/.../)',
                  matched: [{ variable: 'ARGS', key: 'path', value: '../../etc/passwd' }],
                  tags: ['attack-lfi', 'OWASP_CRS', 'paranoia-level/1'],
                },
              ],
            },
            features: { suspicion_score: 0.97, has_path_traversal: true, max_arg_entropy: 3.2 },
          },
          analysis: null,
        },
        {
          capture: {
            request: {
              id: 'req-ok-1',
              timestamp: isoAgo(26),
              method: 'POST',
              host: 'api.acme-shop.eu',
              path: '/api/v1/checkout',
              query: '',
              client_ip: '94.62.118.12',
            },
            verdict: { blocked: false, would_block: false, matched_rules: [] },
            features: { suspicion_score: 0.04, max_arg_entropy: 2.1 },
          },
          analysis: null,
        },
        {
          capture: {
            request: {
              id: 'req-ok-2',
              timestamp: isoAgo(29),
              method: 'GET',
              host: 'app.acme-shop.eu',
              path: '/products/merino-hoodie',
              query: '',
              client_ip: '89.115.201.14',
            },
            verdict: { blocked: false, would_block: false, matched_rules: [] },
            features: { suspicion_score: 0.01, max_arg_entropy: 0 },
          },
          analysis: null,
        },
      ],

      triageLastRun: {
        finished_at: isoAgo(5),
        events_scanned: 48920,
        events_behind: 0,
      },

      triage: [
        {
          id: 'tr-1',
          kind: 'fp_cluster',
          priority: 'high',
          status: 'open',
          classification: 'unclassified',
          resolution: '',
          owner: '',
          notes: '',
          host: 'backoffice.acme-shop.eu',
          method: 'POST',
          route: '/backoffice/posts',
          rule_id: 941160,
          matched_var: 'ARGS:content',
          hit_count: 28,
          distinct_clients: 6,
          context_quality: 'sufficient',
          first_seen: isoDaysAgo(2),
          last_seen: isoAgo(7),
          summary: 'Rule 941160 blocked 28 matching requests from 6 distinct client addresses on POST /backoffice/posts (ARGS:content). Previously observed application behaviour exists in the baseline.',
          proposed_rule: 'SecRule REQUEST_FILENAME "@streq /backoffice/posts" "id:90003,phase:1,pass,nolog,t:normalisePath,ctl:ruleRemoveTargetById=941160;ARGS:content"',
          validation_json: JSON.stringify({
            ok: true,
            passed: true,
            replay_total: 28,
            replay_blocked: 0,
            reason: 'Coraza validation passed. Replayed 28 legitimate editor saves (0 regressions) and 10 XSS probes in other fields (10/10 blocked).',
          }),
          sample_event_id: 'req-941160-cms',
          history: [
            { time: isoDaysAgo(2), actor: 'triage-worker', action: 'created', detail: 'Opened finding (28 matching requests across 6 distinct client addresses)' },
          ],
        },
        {
          id: 'tr-2',
          kind: 'rule_spike',
          priority: 'high',
          status: 'open',
          classification: 'unclassified',
          resolution: '',
          owner: '',
          notes: '',
          host: 'api.acme-shop.eu',
          method: 'GET',
          route: '/api/v1/search',
          rule_id: 942100,
          matched_var: 'ARGS:q',
          hit_count: 142,
          distinct_clients: 19,
          context_quality: 'sufficient',
          first_seen: isoAgo(52),
          last_seen: isoAgo(4),
          summary: 'Unexpected increase in blocked requests: 142 SQLi blocks in the last hour across 19 distinct client addresses (8.4x above 14-day hourly median of 17).',
          proposed_rule: '',
          validation_json: '',
          sample_event_id: 'req-942100-sqli',
          history: [
            { time: isoAgo(45), actor: 'triage-worker', action: 'created', detail: 'Opened traffic spike finding (142 hits vs 17/hr baseline)' },
          ],
        },
        {
          id: 'tr-3',
          kind: 'fp_cluster',
          priority: 'medium',
          status: 'open',
          classification: 'unclassified',
          resolution: '',
          owner: '',
          notes: '',
          host: 'backoffice.acme-shop.eu',
          method: 'POST',
          route: '/backoffice/photos',
          rule_id: 920420,
          matched_var: 'REQUEST_HEADERS:Content-Type',
          hit_count: 19,
          distinct_clients: 4,
          context_quality: 'sufficient',
          first_seen: isoAgo(320),
          last_seen: isoAgo(2),
          summary: 'Rule 920420 rejected 19 Next.js Server Action POST requests using Content-Type: text/plain;charset=UTF-8 from 4 distinct client addresses.',
          proposed_rule: 'SecRule REQUEST_METHOD "@streq POST" "id:90002,phase:1,pass,nolog,chain"\n  SecRule REQUEST_HEADERS:Next-Action "@rx ." "chain"\n  SecRule REQUEST_HEADERS:Content-Type "@beginsWith text/plain" "ctl:requestBodyProcessor=JSON,ctl:ruleRemoveById=920420"',
          validation_json: JSON.stringify({
            ok: true,
            passed: true,
            replay_total: 19,
            replay_blocked: 0,
            reason: 'Coraza validation passed. Replayed 19 Next.js Server Actions (0 regressions) and 12 invalid content-type probes (12/12 blocked).',
          }),
          sample_event_id: 'req-920420-nextjs',
          history: [
            { time: isoAgo(310), actor: 'triage-worker', action: 'created', detail: 'Opened finding (19 matching requests across 4 distinct client addresses)' },
          ],
        },
        {
          id: 'tr-4',
          kind: 'fp_cluster',
          priority: 'medium',
          status: 'open',
          classification: 'unclassified',
          resolution: '',
          owner: '',
          notes: '',
          host: 'api.acme-shop.eu',
          method: 'POST',
          route: '/graphql',
          rule_id: 942190,
          matched_var: 'REQUEST_BODY',
          hit_count: 54,
          distinct_clients: 11,
          context_quality: 'limited',
          first_seen: isoDaysAgo(3),
          last_seen: isoAgo(11),
          summary: 'Rule 942190 matched 54 JSON GraphQL query documents from 11 distinct client addresses on POST /graphql. Limited historical context.',
          proposed_rule: 'SecRule REQUEST_URI "@beginsWith /graphql" "id:90004,phase:1,pass,nolog,ctl:ruleRemoveById=942190"',
          validation_json: JSON.stringify({
            ok: true,
            passed: true,
            replay_total: 54,
            replay_blocked: 0,
            reason: 'Coraza validation passed against 54 GraphQL documents (0 regressions). High-risk scope: verify application query validation.',
          }),
          sample_event_id: 'req-942190-graphql',
          history: [
            { time: isoDaysAgo(3), actor: 'triage-worker', action: 'created', detail: 'Opened finding (54 matching requests across 11 distinct client addresses)' },
          ],
        },
        {
          id: 'tr-5',
          kind: 'exclusion_review',
          priority: 'low',
          status: 'open',
          classification: 'unclassified',
          resolution: '',
          owner: '',
          notes: '',
          host: 'app.acme-shop.eu',
          method: 'POST',
          route: '/legacy-import',
          rule_id: 90001,
          matched_var: '',
          hit_count: 0,
          distinct_clients: 0,
          context_quality: 'sufficient',
          first_seen: isoDaysAgo(74),
          last_seen: isoDaysAgo(74),
          summary: 'Promoted exclusion #90001 (removing CRS 920350 on /legacy-import) has 0 recorded hits over the last 74 days. Review before removing in case a quarterly batch job still uses it.',
          proposed_rule: '',
          validation_json: '',
          sample_event_id: '',
          history: [
            { time: isoDaysAgo(74), actor: 'demo@acme-shop.eu', action: 'promoted', detail: 'Promoted exclusion #90001' },
            { time: isoAgo(360), actor: 'triage-worker', action: 'created', detail: 'Flagged exclusion #90001 for periodic review (74 days without hits)' },
          ],
        },
      ],

      baseline: {
        active: false,
        mode: 'block',
        paused: 'Learning is paused in Block mode.',
        since: isoDaysAgo(21),
        last_write: isoAgo(60),
        min_samples: 20,
        retention_days: 30,
        observations: 412840,
        route_count: 7,
        parameter_count: 23,
        deviation_count_24h: 3,
        dropped_observations: 0,
        routes: [
          { host: 'app.acme-shop.eu', route: '/products/:slug', method: 'GET', count: 164200, first_seen: isoDaysAgo(21), last_seen: isoAgo(1), avg_per_hour: 325, max_per_hour: 810, current_hour: 412, request_bytes_avg: 0, request_bytes_max: 0, statuses: { '200': 163910, '304': 290 }, parameters: ['sort', 'currency'], content_types: [] },
          { host: 'api.acme-shop.eu', route: '/api/v1/search', method: 'GET', count: 92410, first_seen: isoDaysAgo(21), last_seen: isoAgo(1), avg_per_hour: 183, max_per_hour: 520, current_hour: 240, request_bytes_avg: 0, request_bytes_max: 0, statuses: { '200': 92100, '400': 310 }, parameters: ['q', 'page', 'limit', 'category'], content_types: [] },
          { host: 'api.acme-shop.eu', route: '/api/v1/checkout', method: 'POST', count: 18430, first_seen: isoDaysAgo(21), last_seen: isoAgo(3), avg_per_hour: 36, max_per_hour: 120, current_hour: 44, request_bytes_avg: 1240, request_bytes_max: 4820, statuses: { '200': 18110, '422': 320 }, parameters: ['cart_id', 'shipping_method', 'coupon'], content_types: ['application/json'] },
          { host: 'backoffice.acme-shop.eu', route: '/backoffice/posts', method: 'POST', count: 1420, first_seen: isoDaysAgo(21), last_seen: isoAgo(12), avg_per_hour: 3, max_per_hour: 18, current_hour: 5, request_bytes_avg: 3840, request_bytes_max: 24500, statuses: { '200': 1392, '302': 28 }, parameters: ['title', 'slug', 'content', 'status'], content_types: ['application/x-www-form-urlencoded'] },
          { host: 'backoffice.acme-shop.eu', route: '/backoffice/photos', method: 'POST', count: 680, first_seen: isoDaysAgo(14), last_seen: isoAgo(8), avg_per_hour: 2, max_per_hour: 14, current_hour: 4, request_bytes_avg: 640, request_bytes_max: 4120, statuses: { '200': 680 }, parameters: ['album_id'], content_types: ['text/plain;charset=UTF-8', 'multipart/form-data'] },
          { host: 'api.acme-shop.eu', route: '/graphql', method: 'POST', count: 2940, first_seen: isoDaysAgo(3), last_seen: isoAgo(6), avg_per_hour: 41, max_per_hour: 96, current_hour: 58, request_bytes_avg: 520, request_bytes_max: 3910, statuses: { '200': 2940 }, parameters: ['query', 'variables'], content_types: ['application/json'] },
          { host: 'api.acme-shop.eu', route: '/api/v1/sessions/:id', method: 'DELETE', count: 4120, first_seen: isoDaysAgo(21), last_seen: isoAgo(15), avg_per_hour: 8, max_per_hour: 32, current_hour: 11, request_bytes_avg: 0, request_bytes_max: 0, statuses: { '204': 4120 }, parameters: [], content_types: [] },
        ],
        deviations: [
          { kind: 'rate_spike', count: 142, host: 'api.acme-shop.eu', route: '/api/v1/search', method: 'GET', detail: '8.4x above 14-day hourly median', hour: new Date().toISOString().slice(0, 13) + ':00' },
          { kind: 'content_type_change', count: 19, host: 'backoffice.acme-shop.eu', route: '/backoffice/photos', method: 'POST', detail: 'text/plain;charset=UTF-8 (Next-Action)', hour: new Date().toISOString().slice(0, 13) + ':00' },
          { kind: 'new_route', count: 54, host: 'api.acme-shop.eu', route: '/graphql', method: 'POST', detail: 'first observed 3 days ago', hour: new Date(nowMs() - 3600000).toISOString().slice(0, 13) + ':00' },
        ],
      },

      audit: [
        { time: isoAgo(5), actor: 'triage-worker', action: 'triage.pass', target: 'review-queue', detail: 'Scanned 48,920 events; 5 active findings' },
        { time: isoAgo(42), actor: 'demo@acme-shop.eu', action: 'mode.change', target: 'waf', detail: 'Switched WAF mode from observe to block' },
        { time: isoAgo(180), actor: 'demo@acme-shop.eu', action: 'auth.login', target: 'console', detail: 'Local session signed in (operator)' },
        { time: isoDaysAgo(74), actor: 'demo@acme-shop.eu', action: 'rule.promote', target: 'id:90001', detail: 'Promoted exclusion for CRS 920350 on /legacy-import' },
      ],

      users: [
        { id: 'u-1', email: 'demo@acme-shop.eu', name: 'Pedro Silva', role: 'operator', status: 'active', last_login: isoAgo(180) },
        { id: 'u-2', email: 'secops@acme-shop.eu', name: 'Inês Ferreira', role: 'operator', status: 'active', last_login: isoDaysAgo(1) },
        { id: 'u-3', email: 'audit@acme-shop.eu', name: 'External Auditor', role: 'viewer', status: 'active', last_login: isoDaysAgo(5) },
      ],
      invites: [],
    };
  }

  const initialRole = /mode=advisor/.test(window.location.hash || '') ? 'advisor' : 'inline';
  let db = createDemoDB(initialRole);

  function syncTuningRulesFromRaw() {
    db.tuningRules = parseSecLangBlocks(db.tuningSource);
  }
  syncTuningRulesFromRaw();

  function addAudit(action, target, detail) {
    db.audit.unshift({ time: new Date().toISOString(), actor: 'demo@acme-shop.eu', action, target, detail });
  }

  function jsonResp(obj, status) {
    return new Response(JSON.stringify(obj), {
      status: status || 200,
      headers: { 'Content-Type': 'application/json' },
    });
  }

  function triageCounts() {
    const c = { open: 0, under_review: 0, resolved: 0, dismissed: 0, snoozed: 0, high_priority_open: 0 };
    db.triage.forEach(it => {
      if (it.status === 'open') {
        c.open++;
        if (it.priority === 'high') c.high_priority_open++;
      } else if (it.status === 'under_review') {
        c.under_review++;
        if (it.priority === 'high') c.high_priority_open++;
      } else if (it.status === 'resolved') c.resolved++;
      else if (it.status === 'dismissed') c.dismissed++;
      else if (it.status === 'snoozed') c.snoozed++;
    });
    return c;
  }

  function buildVolume(urlObj) {
    const n = Math.min(120, Math.max(10, parseInt(urlObj.searchParams.get('buckets') || '60', 10) || 60));
    const win = urlObj.searchParams.get('window') || '1h';
    const spanMs = ({ '15m': 900000, '1h': 3600000, '6h': 21600000, '24h': 86400000, '7d': 604800000 }[win]) || 3600000;
    const untilMs = urlObj.searchParams.get('until') ? new Date(urlObj.searchParams.get('until')).getTime() : nowMs();
    const stepMs = Math.max(1000, Math.floor(spanMs / n));
    const buckets = [];
    for (let i = 0; i < n; i++) {
      const t = new Date(untilMs - (n - i) * stepMs).toISOString();
      const wave = Math.sin(i * 0.25) * 14 + 34;
      const benign = Math.max(8, Math.round(wave + ((i * 7) % 11)));
      const spike = i >= n - 6 ? 18 : 0;
      const blocked = Math.max(0, Math.round(((i * 3) % 4) + spike));
      const wouldBlock = i % 9 === 0 ? 2 : 0;
      const suspicious = i % 5 === 0 ? 1 : 0;
      buckets.push({
        t,
        benign,
        suspicious,
        would_block: wouldBlock,
        blocked,
        total: benign + suspicious + wouldBlock + blocked,
      });
    }
    return { until: new Date(untilMs).toISOString(), step: stepMs / 1000, buckets };
  }

  async function handleAPI(input, init) {
    const rawUrl = typeof input === 'string' ? input : (input && input.url) || '';
    const url = new URL(rawUrl, window.location.origin);
    const p = url.pathname;
    const method = ((init && init.method) || (input && input.method) || 'GET').toUpperCase();
    let body = {};
    if (init && typeof init.body === 'string' && init.body.trim()) {
      try { body = JSON.parse(init.body); } catch (_) { body = {}; }
    }

    if (p === '/auth/logout') {
      return jsonResp({ ok: true });
    }

    if (p === '/api/me') {
      return jsonResp({
        actor: 'demo@acme-shop.eu',
        email: 'demo@acme-shop.eu',
        role: 'operator',
        email_configured: true,
      });
    }

    if (p === '/api/licence') {
      return jsonResp({
        state: 'evaluation',
        edition: 'evaluation',
        days_left: 29,
        expires: isoDaysFromNow(29),
        apps: 3,
        features: { advisor: true },
      });
    }

    if (p === '/api/onboarding') {
      return jsonResp({
        instance_role: db.instanceRole,
        traffic: { recent: true, seen: db.requestsSeen },
      });
    }

    if (p === '/api/stats') {
      return jsonResp({
        requests_seen: db.requestsSeen,
        requests_blocked: db.requestsBlocked,
        requests_would_block: db.requestsWouldBlock,
        requests_flagged: db.requestsFlagged,
        llm_analyses: db.llmAnalyses,
        llm_quota: { used: db.llmAnalyses, limit: 1000, exhausted: false },
        latency: {
          total: { p50: 2.3, p95: 3.6, p99: 4.3 },
          inspect: { p50: 2.1, p95: 3.1, p99: 3.9 },
        },
        analyze_enabled: db.llmSettings.configured,
        llm_configured: db.llmSettings.configured,
        llm_mode: db.llmMode,
        no_llm: false,
        promote_enabled: true,
        promote_count: db.promoted.length,
        generate_enabled: db.llmSettings.configured,
        waf_mode: db.wafMode,
        deployment: 'self-hosted',
        instance_role: db.instanceRole,
        site_domain: 'acme-shop.eu',
        admin_url: 'https://leafmark.io/demo/',
        version: 'v0.9.10',
        crs_version: catalogData.crs_version || '4.31.0',
        compliance_enabled: true,
        tuning_enabled: true,
        baseline_enabled: true,
        role: 'operator',
        licence: { state: 'valid', edition: 'team', days_left: 340, features: { advisor: true } },
      });
    }

    if (p === '/api/volume') {
      return jsonResp(buildVolume(url));
    }

    if (p === '/api/top-ips') {
      return jsonResp({
        ips: [
          { ip: '185.220.101.44', flagged: 142 },
          { ip: '85.242.18.91', flagged: 47 },
          { ip: '213.30.14.205', flagged: 54 },
          { ip: '45.155.205.88', flagged: 34 },
          { ip: '94.62.118.12', flagged: 14 },
        ],
      });
    }

    if (p === '/api/events') {
      const q = (url.searchParams.get('q') || '').trim().toLowerCase();
      const verdict = url.searchParams.get('verdict') || '';
      const ip = url.searchParams.get('ip') || '';
      const limit = parseInt(url.searchParams.get('limit') || '50', 10) || 50;
      const offset = parseInt(url.searchParams.get('offset') || '0', 10) || 0;
      const sort = url.searchParams.get('sort') || 'recent';

      let list = db.events.filter(ev => {
        const req = ev.capture.request;
        const v = ev.capture.verdict;
        const score = ev.capture.features.suspicion_score || 0;
        if (ip && req.client_ip !== ip) return false;
        if (verdict === 'blocked' && !v.blocked) return false;
        if (verdict === 'would_block' && !v.would_block) return false;
        if (verdict === 'flagged' && !v.blocked && !v.would_block && score < 0.4) return false;
        if (verdict === 'benign' && (v.blocked || v.would_block || score >= 0.4)) return false;
        if (verdict === 'malicious' && (!ev.analysis || ev.analysis.verdict !== 'malicious')) return false;
        if (q) {
          const hay = JSON.stringify(ev).toLowerCase();
          if (!hay.includes(q)) return false;
        }
        return true;
      });
      if (sort === 'score') {
        list = list.slice().sort((a, b) => (b.capture.features.suspicion_score || 0) - (a.capture.features.suspicion_score || 0));
      }
      const total = list.length;
      return jsonResp({
        total,
        events: list.slice(offset, offset + limit),
        ip_flagged: { '185.220.101.44': 142, '85.242.18.91': 47, '213.30.14.205': 54, '45.155.205.88': 34 },
      });
    }

    if (p === '/api/mode' && method === 'POST') {
      db.wafMode = body.mode === 'observe' ? 'observe' : 'block';
      db.baseline.active = db.wafMode === 'observe';
      db.baseline.mode = db.wafMode;
      addAudit('mode.change', 'waf', 'Switched WAF mode to ' + db.wafMode);
      return jsonResp({ mode: db.wafMode });
    }

    if (p === '/api/llm' && method === 'POST') {
      db.llmMode = body.mode || 'off';
      addAudit('llm.mode', 'llm', 'Switched LLM mode to ' + db.llmMode);
      return jsonResp({ mode: db.llmMode });
    }

    if (p === '/api/llm/settings') {
      if (method === 'PUT') {
        db.llmSettings.provider = body.provider || db.llmSettings.provider;
        db.llmSettings.base_url = body.base_url || '';
        db.llmSettings.model = body.model || '';
        if (body.clear_key) db.llmSettings.has_key = false;
        else if (body.api_key) db.llmSettings.has_key = true;
        db.llmSettings.configured = !!(db.llmSettings.base_url && db.llmSettings.model);
        addAudit('llm.settings', db.llmSettings.provider, 'Updated model settings (' + db.llmSettings.model + ')');
        return jsonResp(db.llmSettings);
      }
      return jsonResp(db.llmSettings);
    }

    if (p === '/api/llm/test' && method === 'POST') {
      return jsonResp({ ok: true, model: body.model || db.llmSettings.model });
    }

    if (p === '/api/analyze' && method === 'POST') {
      const ids = Array.isArray(body.ids) ? body.ids : [];
      let queued = 0;
      ids.forEach(id => {
        const ev = db.events.find(e => e.capture.request.id === id);
        if (!ev) return;
        queued++;
        db.llmAnalyses++;
        if (!ev.analysis) {
          const top = (ev.capture.verdict.matched_rules || [])[0];
          const isMal = top && (top.id === 942100 || top.id === 930110 || top.id === 930130);
          ev.analysis = {
            verdict: isMal ? 'malicious' : 'benign',
            attack_type: isMal ? 'attack' : 'none',
            confidence: isMal ? 0.98 : 0.92,
            reasoning: isMal
              ? 'Confirmed exploit payload matching OWASP CRS #' + top.id + '. Keep rule active.'
              : 'Legitimate application request matching OWASP CRS #' + (top ? top.id : 'rule') + ' on ' + ev.capture.request.path + '. Recommend a scoped exclusion.',
            rule: isMal || !top
              ? ''
              : 'SecRule REQUEST_FILENAME "@beginsWith ' + ev.capture.request.path + '" "id:' + (db.nextPromotedId) + ',phase:1,pass,nolog,t:normalisePath,ctl:ruleRemoveTargetById=' + top.id + ';REQUEST_BODY"',
          };
        }
      });
      return jsonResp({ queued });
    }

    if (p === '/api/generate' && method === 'POST') {
      const ev = db.events.find(e => e.capture.request.id === body.id);
      if (!ev) return jsonResp({ error: 'event not found' }, 404);
      const req = ev.capture.request;
      if (!ev.analysis) ev.analysis = { verdict: 'malicious', attack_type: 'sqli', confidence: 0.99, reasoning: 'Confirmed attack.' };
      ev.analysis.rule = 'SecRule REQUEST_FILENAME "@streq ' + req.path + '" "id:' + db.nextPromotedId + ',phase:2,deny,status:403,log,msg:\'Block probe on ' + req.path + '\'"';
      return jsonResp({ rule: ev.analysis.rule });
    }

    if (p === '/api/promote') {
      if (method === 'GET') {
        return jsonResp({ enabled: true, history: db.promoted });
      }
      if (method === 'POST') {
        const ev = db.events.find(e => e.capture.request.id === body.id);
        if (!ev || !ev.analysis || !ev.analysis.rule) {
          return jsonResp({ error: 'No proposed rule found for this request.' }, 400);
        }
        const ruleText = ev.analysis.rule;
        const id = parseRuleId(ruleText) || db.nextPromotedId++;
        if (id >= db.nextPromotedId) db.nextPromotedId = id + 1;
        db.promoted.push({
          id,
          time: new Date().toISOString(),
          source: 'manual',
          kind: ruleText.includes('ctl:ruleRemove') ? 'exclusion' : 'blocking',
          state: 'enforcing',
          attack_type: ev.analysis.attack_type || 'exclusion',
          confidence: ev.analysis.confidence || 0.95,
          note: 'Promoted from Traffic (' + ev.capture.request.path + ')',
          rule: ruleText,
        });
        addAudit('rule.promote', 'id:' + id, 'Promoted rule from Traffic (' + ev.capture.request.path + ')');
        return jsonResp({
          ok: true,
          reason: db.instanceRole === 'advisor'
            ? 'validated & written to export.conf (click Download exclusions)'
            : 'validated by Coraza, promoted & reloaded live (see Rules tab)',
        });
      }
    }

    if (p === '/api/promote/enforce' && method === 'POST') {
      const item = db.promoted.find(x => x.id === body.id);
      if (item) item.state = 'enforcing';
      return jsonResp({ ok: true });
    }

    if (p === '/api/promote/update' && method === 'POST') {
      const err = validateSecLang(body.rule);
      if (err) return jsonResp({ error: err }, 400);
      const item = db.promoted.find(x => x.id === body.id);
      if (!item) return jsonResp({ error: 'Promoted rule not found.' }, 404);
      item.rule = String(body.rule).trim();
      const newId = parseRuleId(item.rule);
      if (newId) item.id = newId;
      addAudit('rule.update', 'id:' + item.id, 'Updated promoted rule via Rules tab');
      return jsonResp({ ok: true });
    }

    if (p === '/api/promote/remove' && method === 'POST') {
      db.promoted = db.promoted.filter(x => x.id !== body.id);
      addAudit('rule.delete', 'id:' + body.id, 'Deleted promoted rule via Rules tab');
      return jsonResp({ ok: true });
    }

    if (p === '/api/revert' && method === 'POST') {
      if (!db.promoted.length) return jsonResp({ error: 'No promotions to revert.' }, 400);
      if (typeof body.index === 'number') {
        db.promoted = db.promoted.slice(0, Math.max(0, body.index));
      } else {
        db.promoted.pop();
      }
      addAudit('rule.revert', 'promoted.conf', 'Reverted promoted rules');
      return jsonResp({ ok: true, attack_type: 'exclusion' });
    }

    if (p === '/api/rules') {
      if (method === 'PUT') {
        const src = String(body.source || '');
        if (src.trim()) {
          const blocks = parseSecLangBlocks(src);
          for (const b of blocks) {
            const err = validateSecLang(b.seclang);
            if (err) return jsonResp({ error: err }, 400);
          }
        }
        db.tuningSource = src;
        syncTuningRulesFromRaw();
        addAudit('rules.save', 'tuning.conf', 'Saved and reloaded tuning.conf');
        return jsonResp({ ok: true });
      }
      return jsonResp({ path: '/var/lib/leafmark/tuning.conf', source: db.tuningSource });
    }

    if (p === '/api/rules/catalog') {
      await catalogReady;
      return jsonResp({
        crs_version: catalogData.crs_version || '4.31.0',
        can_edit_promo: true,
        can_del_promo: true,
        tuning_enabled: true,
        tuning_path: '/var/lib/leafmark/tuning.conf',
        promoted: db.promoted,
        tuning_rules: db.tuningRules,
        crs: catalogData.rules || [],
      });
    }

    if (p === '/api/rules/entry' && method === 'POST') {
      const act = body.action;
      if (act === 'add') {
        const err = validateSecLang(body.rule);
        if (err) return jsonResp({ error: err }, 400);
        const sep = db.tuningSource && !db.tuningSource.endsWith('\n') ? '\n\n' : '\n';
        db.tuningSource = (db.tuningSource ? db.tuningSource + sep : '') + String(body.rule).trim() + '\n';
        syncTuningRulesFromRaw();
        addAudit('rules.add', 'tuning.conf', 'Added custom rule #' + parseRuleId(body.rule));
        return jsonResp({ ok: true });
      }
      if (act === 'update') {
        const err = validateSecLang(body.rule);
        if (err) return jsonResp({ error: err }, 400);
        const target = db.tuningRules.find(x => x.id === body.id);
        if (!target) return jsonResp({ error: 'Rule not found in tuning.conf' }, 404);
        db.tuningSource = db.tuningSource.replace(target.seclang, String(body.rule).trim());
        syncTuningRulesFromRaw();
        addAudit('rules.update', 'id:' + body.id, 'Updated tuning rule');
        return jsonResp({ ok: true });
      }
      if (act === 'delete') {
        const target = db.tuningRules.find(x => x.id === body.id);
        if (!target) return jsonResp({ error: 'Rule not found in tuning.conf' }, 404);
        db.tuningSource = db.tuningSource.replace(target.seclang, '').replace(/\n{3,}/g, '\n\n').trim() + '\n';
        syncTuningRulesFromRaw();
        addAudit('rules.delete', 'id:' + body.id, 'Deleted tuning rule');
        return jsonResp({ ok: true });
      }
      return jsonResp({ error: 'unknown action' }, 400);
    }

    if (p === '/api/tuning/packs') {
      await catalogReady;
      const packs = (catalogData.packs || []).map(pk => ({
        id: pk.id,
        name: pk.name,
        version: pk.version,
        description: pk.description,
        stack: pk.stack,
        status: pk.status,
        risk: pk.risk,
        compatible: true,
        installed: !!db.installedPacks[pk.id],
      }));
      return jsonResp({ packs });
    }

    if (p.startsWith('/api/tuning/packs/')) {
      await catalogReady;
      const pid = decodeURIComponent(p.slice('/api/tuning/packs/'.length));
      const pk = (catalogData.packs || []).find(x => x.id === pid);
      if (!pk) return jsonResp({ error: 'Pack not found' }, 404);
      const beginMarker = '# BEGIN leafmark tuning pack: ' + pk.id + ' v' + pk.version;
      const endMarker = '# END leafmark tuning pack: ' + pk.id + ' v' + pk.version;
      const reBlock = new RegExp('# BEGIN leafmark tuning pack: ' + pk.id + '[\\s\\S]*?# END leafmark tuning pack: ' + pk.id + '[^\\n]*\\n?', 'g');

      if (method === 'POST') {
        db.installedPacks[pk.id] = true;
        db.tuningSource = db.tuningSource.replace(reBlock, '').trim();
        const block = beginMarker + '\n' + String(pk.exclusions || '').trim() + '\n' + endMarker + '\n';
        db.tuningSource = (db.tuningSource ? db.tuningSource + '\n\n' : '') + block;
        syncTuningRulesFromRaw();
        addAudit('tuning.install', pk.id, 'Installed tuning pack ' + pk.name + ' v' + pk.version);
        return jsonResp({ ok: true, id: pk.id, installed: true });
      }
      if (method === 'DELETE') {
        delete db.installedPacks[pk.id];
        db.tuningSource = db.tuningSource.replace(reBlock, '').replace(/\n{3,}/g, '\n\n').trim() + '\n';
        syncTuningRulesFromRaw();
        addAudit('tuning.uninstall', pk.id, 'Uninstalled tuning pack ' + pk.name);
        return jsonResp({ ok: true, id: pk.id, installed: false });
      }
    }

    // Static demonstration only. No engine or customer traffic in the browser.
    if (p === '/api/simulations/hosts') {
      const example=db.triage.find(it=>it.id==='tr-1');
      return jsonResp({hosts:[example.host],advisor:db.instanceRole==='advisor',demo:example.proposed_rule});
    }
    if (p === '/api/simulations' && method === 'POST') {
      if (body.finding !== 'tr-1' && body.host !== 'backoffice.acme-shop.eu') return new Response('Open the sample editor finding for the demo preview.', {status:400});
      return jsonResp({id:'example'},202);
    }
    if (p === '/api/simulations/example') {
      return jsonResp({status:'complete', result:{
        demo:true, selected:40, compared:38, new_allows:28, new_blocks:0,
        still_blocked:10, still_allowed:0, failed:0, unprocessed:0, skipped:2,
        disagreements:0, rule_changes:0, allowed_samples:0, reasons:{'partial body':2},
      }});
    }
    if (p === '/api/simulations/example/changes') {
      const changes=Array.from({length:28},(_,i)=>({
        id:i?'demo-editor-'+i:'req-941160-cms',route:'POST /backoffice/posts',
        original:'blocked',trigger:i===0,before:{block:true,rules:[941160]},after:{block:false,rules:[]},
      }));
      return jsonResp({changes,next:changes.length,total:changes.length});
    }
    if (p === '/api/triage') {
      const st = url.searchParams.get('status') || 'active';
      const pri = url.searchParams.get('priority') || '';
      const kind = url.searchParams.get('kind') || '';
      const query=(url.searchParams.get('q')||'').trim().toLowerCase();
      const offset=Number(url.searchParams.get('offset')||0);
      const limit=Number(url.searchParams.get('limit')||100);
      const items = db.triage.filter(it => {
        if (st === 'active' && it.status !== 'open' && it.status !== 'under_review') return false;
        if (st !== 'active' && st !== 'all' && it.status !== st) return false;
        if (pri && it.priority !== pri) return false;
        if (kind && it.kind !== kind) return false;
        if (query && ![it.host,it.method,it.route,it.rule_id,it.matched_var,it.summary,it.classification,it.owner].join(' ').toLowerCase().includes(query)) return false;
        return true;
      });
      return jsonResp({
        enabled: true,
        can_investigate: db.llmSettings.configured,
        can_preview: true,
        can_promote: db.instanceRole !== 'advisor',
        role: db.instanceRole,
        counts: triageCounts(),
        last_run: db.triageLastRun,
        events_behind: 0,
        total:items.length, items:items.slice(offset,offset+limit),
      });
    }

    if (p === '/api/triage/run' && method === 'POST') {
      db.triageLastRun = { finished_at: new Date().toISOString(), events_scanned: db.requestsSeen, events_behind: 0 };
      addAudit('triage.run', 'review-queue', 'Manual background analysis pass completed');
      return jsonResp({ ok: true });
    }

    if (p.startsWith('/api/triage/')) {
      const rest = p.slice('/api/triage/'.length);
      const parts = rest.split('/');
      const id = decodeURIComponent(parts[0]);
      const sub = parts[1] || '';
      const item = db.triage.find(x => x.id === id);
      if (!item) return jsonResp({ error: 'Finding not found' }, 404);

      if (!sub && method === 'GET') {
        const sampleEv = item.sample_event_id ? db.events.find(e => e.capture.request.id === item.sample_event_id) : null;
        return jsonResp({ item, history: item.history || [], sample_event: sampleEv });
      }

      if (!sub && method === 'POST') {
        item.status = body.status || item.status;
        item.classification = body.classification || item.classification;
        item.resolution = body.resolution || '';
        item.owner = body.owner || '';
        item.notes = body.notes || '';
        item.reviewed_by = 'demo@acme-shop.eu';
        item.reviewed_at = new Date().toISOString();
        const detail = 'Status → ' + item.status + (item.classification !== 'unclassified' ? ' (' + item.classification + ')' : '') + (item.notes ? ' — ' + item.notes : '');
        item.history.unshift({ time: item.reviewed_at, actor: 'demo@acme-shop.eu', action: 'decision', detail });
        addAudit('triage.decision', item.id, detail);
        return jsonResp({ item });
      }

      if (sub === 'investigate' && method === 'POST') {
        const kind = body.kind || 'auto';
        const inst = (body.instruction || '').trim();
        const nextId = db.nextPromotedId;
        if (kind === 'block' || (kind === 'auto' && item.kind === 'rule_spike')) {
          item.proposed_rule = 'SecRule REQUEST_FILENAME "@streq ' + item.route + '" "id:' + nextId + ',phase:2,deny,status:403,log,msg:\'Block scripted probe on ' + item.route + '\'"';
          item.validation_json = JSON.stringify({
            ok: true,
            passed: true,
            replay_total: 24,
            replay_blocked: 0,
            reason: 'Drafted blocking rule' + (inst ? ' (' + inst + ')' : '') + '. Replayed against 24 clean requests (0 regressions).',
          });
        } else {
          const targetVar = item.matched_var || 'ARGS:content';
          item.proposed_rule = 'SecRule REQUEST_FILENAME "@streq ' + item.route + '" "id:' + nextId + ',phase:1,pass,nolog,t:normalisePath,ctl:ruleRemoveTargetById=' + item.rule_id + ';' + targetVar + '"';
          item.validation_json = JSON.stringify({
            ok: true,
            passed: true,
            replay_total: item.hit_count || 20,
            replay_blocked: 0,
            reason: 'Coraza validation passed' + (inst ? ' (' + inst + ')' : '') + '. Replayed legitimate samples with 0 regressions and attacks remain blocked.',
          });
        }
        item.history.unshift({ time: new Date().toISOString(), actor: 'demo@acme-shop.eu', action: 'investigate', detail: 'Drafted ' + kind + ' rule with model' + (inst ? ': ' + inst : '') });
        db.llmAnalyses++;
        return jsonResp({ item });
      }

      if (sub === 'apply' && method === 'POST') {
        const ruleText = String(body.rule || '').trim();
        const err = validateSecLang(ruleText);
        if (err) return jsonResp({ error: err }, 400);
        if (db.instanceRole === 'advisor') {
          item.proposed_rule = ruleText;
          item.status = 'resolved';
          item.resolution = 'exclusion_exported';
          item.reviewed_by = 'demo@acme-shop.eu';
          item.reviewed_at = new Date().toISOString();
          item.history.unshift({ time: item.reviewed_at, actor: 'demo@acme-shop.eu', action: 'export', detail: 'Exported SecLang rule for external WAF' });
          addAudit('triage.export', item.id, 'Exported SecLang exclusion from Review queue');
          return jsonResp({ ok: true, mode: 'export', seclang: ruleText });
        }
        const rid = parseRuleId(ruleText) || db.nextPromotedId++;
        if (rid >= db.nextPromotedId) db.nextPromotedId = rid + 1;
        db.promoted.push({
          id: rid,
          time: new Date().toISOString(),
          source: 'manual',
          kind: ruleText.includes('ctl:ruleRemove') ? 'exclusion' : 'blocking',
          state: 'enforcing',
          attack_type: item.kind,
          confidence: 0.95,
          note: 'Promoted from Review queue (' + item.route + ')',
          rule: ruleText,
        });
        item.proposed_rule = ruleText;
        item.status = 'resolved';
        item.classification = item.kind === 'rule_spike' ? 'security_event' : 'false_positive';
        item.resolution = 'rule_promoted';
        item.reviewed_by = 'demo@acme-shop.eu';
        item.reviewed_at = new Date().toISOString();
        item.history.unshift({ time: item.reviewed_at, actor: 'demo@acme-shop.eu', action: 'apply', detail: 'Promoted rule #' + rid + ' to active WAF' });
        addAudit('triage.apply', 'id:' + rid, 'Promoted rule from Review queue (' + item.route + ')');
        return jsonResp({ ok: true, mode: 'promote', id: rid });
      }
    }

    if (p === '/api/baseline') {
      return jsonResp(db.baseline);
    }

    if (p === '/api/audit') {
      const q = (url.searchParams.get('q') || '').trim().toLowerCase();
      const act = url.searchParams.get('action') || '';
      const limit = parseInt(url.searchParams.get('limit') || '50', 10) || 50;
      const offset = parseInt(url.searchParams.get('offset') || '0', 10) || 0;
      const list = db.audit.filter(e => {
        if (act && e.action !== act) return false;
        if (q && !(e.actor + ' ' + e.action + ' ' + e.target + ' ' + e.detail).toLowerCase().includes(q)) return false;
        return true;
      });
      return jsonResp({ total: list.length, entries: list.slice(offset, offset + limit) });
    }

    if (p === '/api/reports/hosts') {
      return jsonResp({ hosts: ['acme-shop.eu', 'backoffice.acme-shop.eu', 'api.acme-shop.eu'] });
    }

    if (p === '/api/users') {
      return jsonResp({ users: db.users });
    }

    if (p.startsWith('/api/users/')) {
      const rest = p.slice('/api/users/'.length).split('/');
      const uid = decodeURIComponent(rest[0]);
      const action = rest[1] || '';
      const u = db.users.find(x => x.id === uid);
      if (!u) return jsonResp({ error: 'User not found' }, 404);
      if (action === 'reset' && method === 'POST') {
        return jsonResp({ url: '/invite?token=demo-reset-token', emailed: false });
      }
      if (action === 'sessions' && method === 'DELETE') {
        addAudit('user.sessions', u.email, 'Revoked sessions');
        return jsonResp({ ok: true });
      }
      if (!action && method === 'PATCH') {
        if (body.role) u.role = body.role;
        if (body.status) u.status = body.status;
        addAudit('user.update', u.email, 'Updated user account');
        return jsonResp({ user: u });
      }
      if (!action && method === 'DELETE') {
        db.users = db.users.filter(x => x.id !== uid);
        addAudit('user.delete', u.email, 'Deleted user account');
        return jsonResp({ ok: true });
      }
    }

    if (p === '/api/invites') {
      if (method === 'POST') {
        const inv = { id: 'inv-' + Date.now(), email: body.email, role: body.role || 'viewer', kind: 'invite', expires_at: isoDaysFromNow(7) };
        db.invites.unshift(inv);
        addAudit('user.invite', inv.email, 'Created ' + inv.role + ' invite');
        return jsonResp({ url: '/invite?token=demo-invite-token', emailed: false });
      }
      return jsonResp({ invites: db.invites });
    }

    if (p.startsWith('/api/invites/') && method === 'DELETE') {
      const iid = decodeURIComponent(p.slice('/api/invites/'.length));
      db.invites = db.invites.filter(x => x.id !== iid);
      return jsonResp({ ok: true });
    }

    return jsonResp({ error: 'not implemented in sandbox: ' + p }, 404);
  }

  // Intercept window.fetch before the real console script loads.
  window.fetch = function (input, init) {
    const rawUrl = typeof input === 'string' ? input : (input && input.url) || '';
    if (rawUrl.startsWith('/api/') || rawUrl.startsWith('/auth/')) {
      return handleAPI(input, init);
    }
    return nativeFetch(input, init);
  };

  function triggerBlobDownload(filename, content, mime) {
    const blob = new Blob([content], { type: mime || 'text/plain;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  }

  // Intercept direct download links and logout inside the sandbox.
  document.addEventListener('click', e => {
    const a = e.target.closest('a[href^="/api/"]');
    if (a) {
      e.preventDefault();
      const href = a.getAttribute('href') || '';
      if (href.startsWith('/api/reports/compliance')) {
        window.open('../assets/compliance-report-sample.pdf', '_blank', 'noopener');
      } else if (href.startsWith('/api/export.conf')) {
        const conf = '# Exported by leafmark Advisor (sandbox)\n\n' + db.promoted.map(r => r.rule).join('\n\n') + '\n';
        triggerBlobDownload('leafmark-exclusions.conf', conf, 'text/plain;charset=utf-8');
      } else if (href.startsWith('/api/audit.csv')) {
        const csv = 'time,actor,action,target,detail\n' + db.audit.map(x => [x.time, x.actor, x.action, x.target, x.detail].map(v => '"' + String(v || '').replace(/"/g, '""') + '"').join(',')).join('\n') + '\n';
        triggerBlobDownload('leafmark-audit.csv', csv, 'text/csv;charset=utf-8');
      } else if (href.startsWith('/api/baseline/report')) {
        const csv = 'host,route,method,count,avg_per_hour\n' + db.baseline.routes.map(r => [r.host, r.route, r.method, r.count, r.avg_per_hour].join(',')).join('\n') + '\n';
        triggerBlobDownload('leafmark-baseline.csv', csv, 'text/csv;charset=utf-8');
      }
      return;
    }

    const logout = e.target.closest('#logout');
    if (logout) {
      e.preventDefault();
      e.stopImmediatePropagation();
      resetDemo();
    }
  }, true);

  function syncModeButtons() {
    const inBtn = document.getElementById('lm-demo-inline');
    const adBtn = document.getElementById('lm-demo-advisor');
    if (inBtn) inBtn.classList.toggle('active', db.instanceRole === 'inline');
    if (adBtn) adBtn.classList.toggle('active', db.instanceRole === 'advisor');
  }

  function refreshAllConsoleViews() {
    if (typeof window.refresh === 'function') window.refresh();
    if (typeof window.loadReviewQueue === 'function') window.loadReviewQueue();
    if (typeof window.loadRulesCatalog === 'function') window.loadRulesCatalog();
    if (typeof window.loadRules === 'function') window.loadRules();
    if (typeof window.loadPromotions === 'function') window.loadPromotions();
    if (typeof window.loadTuningPacks === 'function') window.loadTuningPacks();
  }

  function resetDemo() {
    const role = db.instanceRole;
    db = createDemoDB(role);
    syncTuningRulesFromRaw();
    document.querySelectorAll('.lm-demo-scen').forEach(btn => {
      btn.classList.remove('done');
      const num = btn.querySelector('.lm-demo-num');
      if (num) num.textContent = btn.dataset.num || '';
    });
    const detail = document.getElementById('rq-detail-card');
    if (detail) detail.hidden = true;
    if (typeof window.selectTab === 'function') window.selectTab('traffic');
    refreshAllConsoleViews();
  }

  function markScenario(btn) {
    if (!btn) return;
    btn.classList.add('done');
    const num = btn.querySelector('.lm-demo-num');
    if (num) num.textContent = '✓';
  }

  async function runScenario(name) {
    const btn = document.querySelector('.lm-demo-scen[data-scenario="' + name + '"]');
    markScenario(btn);
    if (name === 'nextjs') {
      if (typeof window.selectTab === 'function') window.selectTab('traffic');
      await new Promise(r => setTimeout(r, 80));
      const whyBtn = document.querySelector('button[data-why][data-id="req-920420-nextjs"]');
      if (whyBtn) {
        if (whyBtn.getAttribute('aria-expanded') !== 'true') whyBtn.click();
        whyBtn.closest('tr')?.scrollIntoView({ behavior: 'smooth', block: 'center' });
      }
    } else if (name === 'review') {
      if (typeof window.selectTab === 'function') window.selectTab('review');
      await new Promise(r => setTimeout(r, 120));
      if (typeof window.openReviewDetail === 'function') window.openReviewDetail('tr-1');
    } else if (name === 'rules') {
      if (typeof window.jumpToRule === 'function') window.jumpToRule('942100');
    } else if (name === 'sqli') {
      if (typeof window.selectTab === 'function') window.selectTab('traffic');
      await new Promise(r => setTimeout(r, 80));
      const whyBtn = document.querySelector('button[data-why][data-id="req-942100-sqli"]');
      if (whyBtn) {
        if (whyBtn.getAttribute('aria-expanded') !== 'true') whyBtn.click();
        whyBtn.closest('tr')?.scrollIntoView({ behavior: 'smooth', block: 'center' });
      }
    }
  }

  window.addEventListener('DOMContentLoaded', () => {
    syncModeButtons();

    document.getElementById('lm-demo-inline')?.addEventListener('click', () => {
      db.instanceRole = 'inline';
      syncModeButtons();
      refreshAllConsoleViews();
    });
    document.getElementById('lm-demo-advisor')?.addEventListener('click', () => {
      db.instanceRole = 'advisor';
      syncModeButtons();
      refreshAllConsoleViews();
    });
    document.getElementById('lm-demo-reset')?.addEventListener('click', resetDemo);

    document.querySelectorAll('.lm-demo-scen').forEach(btn => {
      btn.addEventListener('click', () => runScenario(btn.dataset.scenario));
    });

    const m = (window.location.hash || '').match(/scenario=([a-z]+)/);
    if (m) setTimeout(() => runScenario(m[1]), 250);
  });

  window.addEventListener('hashchange', () => {
    const h = window.location.hash || '';
    const modeM = h.match(/mode=(inline|advisor)/);
    if (modeM && modeM[1] !== db.instanceRole) {
      db.instanceRole = modeM[1];
      syncModeButtons();
      refreshAllConsoleViews();
    }
    const scenM = h.match(/scenario=([a-z]+)/);
    if (scenM) runScenario(scenM[1]);
  });
})();
