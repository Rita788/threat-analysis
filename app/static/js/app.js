/* 威胁分析工作平台 —— AI 智能查询前端逻辑
 *
 * 页面只需提供三样东西：
 *   #console[data-endpoint]  查询控制台（查询内容 + 执行按钮）
 *   #query-input             查询内容输入框
 *   #result                  结果渲染区
 * 其余全部由本文件接管。
 */
(function () {
  'use strict';

  // 结算结果的标签样式映射（判定 / 级别 / 状态统一上色）
  var BADGE_CLASS = {
    '恶意': 'badge-critical',
    '不可信': 'badge-critical',
    '可疑': 'badge-medium',
    '可信': 'badge-low',
    '严重': 'badge-critical',
    '高': 'badge-high',
    '中': 'badge-medium',
    '低': 'badge-low',
    '处置中': 'badge-high',
    '已闭环': 'badge-low',
    '是': 'badge-high',
    '否': 'badge-low'
  };

  var BADGE_COLUMNS = ['verdict', 'severity', 'status', 'exposed', 'exploited'];

  var ENTITY_LABELS = {
    ips: 'IP', domains: '域名', urls: 'URL', hashes: '哈希', cves: 'CVE',
    incident_ids: '事件编号', hostnames: '主机', ports: '端口',
    severity: '级别', status: '状态', time_window_hours: '时间窗口(小时)'
  };

  var FILTER_LABELS = {
    severity: '级别', status: '状态', time_window_hours: '时间窗口(小时)',
    port: '端口', keyword: '关键字'
  };

  function el(id) {
    return document.getElementById(id);
  }

  function escapeHtml(value) {
    if (value === null || value === undefined) return '';
    return String(value).replace(/[&<>"']/g, function (ch) {
      return { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[ch];
    });
  }

  /* ---------------- 渲染：AI 解析面板 ---------------- */
  function renderChips(source, labels) {
    var chips = [];
    Object.keys(source || {}).forEach(function (key) {
      var label = labels[key] || key;
      var value = source[key];
      if (value === null || value === undefined || value === '') return;
      if (Array.isArray(value)) {
        value.forEach(function (item) {
          chips.push('<span class="chip-static">' + escapeHtml(label) + '：' + escapeHtml(item) + '</span>');
        });
      } else {
        chips.push('<span class="chip-static">' + escapeHtml(label) + '：' + escapeHtml(value) + '</span>');
      }
    });
    return chips.join('');
  }

  function renderAiPanel(payload) {
    var ai = payload.ai || {};
    var steps = (ai.steps || []).map(function (step) {
      return '<li>' + escapeHtml(step) + '</li>';
    }).join('');

    var entityChips = renderChips(ai.entities, ENTITY_LABELS);
    var filterChips = renderChips(ai.filters, FILTER_LABELS);

    var confidence = ai.confidence === undefined ? '-' : ai.confidence;

    return '' +
      '<div class="ai-panel">' +
        '<div class="ai-panel-head">' +
          '<span class="ai-tag">AI 解析过程</span>' +
          '<span class="ai-module">命中模块：' + escapeHtml(payload.module_name || '-') + '</span>' +
          '<span class="ai-confidence">置信度 ' + escapeHtml(confidence) + '</span>' +
        '</div>' +
        '<p class="ai-explanation">' + escapeHtml(ai.explanation || '') + '</p>' +
        (entityChips ? '<div class="ai-chips">' + entityChips + '</div>' : '') +
        (filterChips ? '<div class="ai-chips">' + filterChips + '</div>' : '') +
        (steps ? '<ol class="ai-steps">' + steps + '</ol>' : '') +
      '</div>';
  }

  /* ---------------- 渲染：结果表格 ---------------- */
  function renderTable(columns, rows) {
    var head = columns.map(function (column) {
      return '<th>' + escapeHtml(column.label) + '</th>';
    }).join('');

    var body = rows.map(function (row) {
      var cells = columns.map(function (column) {
        var raw = row[column.key];
        var text = (raw === null || raw === undefined || raw === '') ? '-' : raw;
        var badge = BADGE_COLUMNS.indexOf(column.key) !== -1 ? BADGE_CLASS[text] : null;
        if (badge) {
          return '<td><span class="badge ' + badge + '">' + escapeHtml(text) + '</span></td>';
        }
        return '<td>' + escapeHtml(text) + '</td>';
      }).join('');
      return '<tr>' + cells + '</tr>';
    }).join('');

    return '' +
      '<div class="table-wrap">' +
        '<table class="result-table">' +
          '<thead><tr>' + head + '</tr></thead>' +
          '<tbody>' + body + '</tbody>' +
        '</table>' +
      '</div>';
  }

  function renderRelatedIncidents(list) {
    var items = list.map(function (item) {
      return '<li>' +
        '<strong>' + escapeHtml(item.id) + '</strong>' +
        '<span>' + escapeHtml(item.title) + '</span>' +
        '<em>' + escapeHtml(item.status) + '</em>' +
        '</li>';
    }).join('');
    return '<div class="related"><h3>关联事件</h3><ul>' + items + '</ul></div>';
  }

  /* ---------------- 渲染：整体结果 ---------------- */
  function renderResult(payload) {
    var box = el('result');
    box.hidden = false;

    if (!payload.ok) {
      var message = payload.error || payload.summary || (payload.ai && payload.ai.explanation) || '查询未能执行。';
      var missing = (payload.missing || []).length
        ? '<p class="missing">还需要补充：' + payload.missing.map(escapeHtml).join('、') + '</p>'
        : '';
      box.innerHTML = '' +
        '<div class="result-error">' +
          '<h3>这条查询没能解析出可执行的内容</h3>' +
          '<p>' + escapeHtml(message) + '</p>' +
          missing +
        '</div>' +
        renderAiPanel(payload);
      return;
    }

    var parts = [];
    parts.push(renderAiPanel(payload));
    parts.push(
      '<div class="result-summary"><span class="result-summary-tag">结论</span>' +
      '<span>' + escapeHtml(payload.summary || '') + '</span></div>'
    );

    if (payload.text) {
      parts.push('<pre class="result-text">' + escapeHtml(payload.text) + '</pre>');
    }
    if (payload.rows && payload.rows.length) {
      parts.push(renderTable(payload.columns || [], payload.rows));
    }
    if (payload.not_found && payload.not_found.length) {
      parts.push(
        '<div class="result-warn">情报库未收录以下指标：' +
        payload.not_found.map(escapeHtml).join('、') + '</div>'
      );
    }
    if (payload.extra && payload.extra.related_incidents && payload.extra.related_incidents.length) {
      parts.push(renderRelatedIncidents(payload.extra.related_incidents));
    }

    box.innerHTML = parts.join('');
  }

  /* ---------------- 执行查询 ---------------- */
  function run() {
    var consoleEl = el('console');
    var input = el('query-input');
    var button = el('run-query');
    var box = el('result');
    var query = input.value.trim();

    if (!query) {
      box.hidden = false;
      box.innerHTML = '' +
        '<div class="result-error">' +
          '<h3>查询内容不能为空</h3>' +
          '<p>请先在查询框里填写要查询的内容，或者点一个示例。</p>' +
        '</div>';
      return;
    }

    button.disabled = true;
    button.textContent = '查询中…';
    box.hidden = false;
    box.innerHTML = '<div class="loading">AI 正在解析查询内容并执行查询…</div>';

    fetch(consoleEl.dataset.endpoint, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ query: query })
    })
      .then(function (response) {
        return response.json().then(function (payload) {
          return { ok: response.ok, status: response.status, payload: payload };
        });
      })
      .then(function (result) {
        if (!result.ok && !result.payload.ok) {
          renderResult({
            ok: false,
            error: result.payload.error || ('请求失败（HTTP ' + result.status + '）'),
            ai: {},
            module_name: '-'
          });
          return;
        }
        renderResult(result.payload);
      })
      .catch(function (error) {
        box.innerHTML = '' +
          '<div class="result-error">' +
            '<h3>查询请求失败</h3>' +
            '<p>' + escapeHtml(error.message) + '</p>' +
          '</div>';
      })
      .then(function () {
        button.disabled = false;
        button.textContent = '开始查询';
      });
  }

  /* ---------------- 初始化 ---------------- */
  function init() {
    var consoleEl = el('console');
    if (!consoleEl) return;

    var input = el('query-input');
    var button = el('run-query');

    button.addEventListener('click', run);

    input.addEventListener('keydown', function (event) {
      if ((event.ctrlKey || event.metaKey) && event.key === 'Enter') {
        event.preventDefault();
        run();
      }
    });

    document.querySelectorAll('.js-example').forEach(function (chip) {
      chip.addEventListener('click', function () {
        input.value = chip.dataset.query;
        run();
      });
    });
  }

  document.addEventListener('DOMContentLoaded', init);
})();
