// 平滑 SSE 输出：只在检测到上游「攒包」时才启用打字机铺开，正常小包原样透传。
// 会被注入到部署副本的 index.html（<head> 最前），在页面自带 shim 之前接管 fetch。

(function () {
  var BURST_MIN = 12;    // 单个 text_delta ≥ 8 字符 → 判定为攒包
  var TICK_MS = 12;     // 铺开节奏
  var DRAIN_TICKS = 6;  // 一个包约 6 个 tick 铺完

  var encoder = new TextEncoder();

  function isEventStream(res) {
    try {
      var ct = (res.headers.get("content-type") || "").toLowerCase();
      return ct.indexOf("text/event-stream") >= 0;
    } catch (e) { return false; }
  }

  function smooth(stream) {
    var reader = stream.getReader();
    var decoder = new TextDecoder();
    var queue = [];
    var timer = null;
    var ctrl = null;
    var smoothing = false;   // 只有出现过攒包才为 true

    function send(type, payload) {
      try {
        ctrl.enqueue(encoder.encode("event: " + type + "\ndata: " + JSON.stringify(payload) + "\n\n"));
      } catch (e) {}
    }

    function emitText(index, text) {
      send("content_block_delta", {
        type: "content_block_delta",
        index: index,
        delta: { type: "text_delta", text: text }
      });
    }

    function flushAll() {
      while (queue.length) {
        var it = queue.shift();
        emitText(it.index, it.text);
      }
    }

    function tick() {
      if (!queue.length) return;
      var total = 0;
      for (var i = 0; i < queue.length; i++) total += queue[i].text.length;
      var take = Math.max(1, Math.ceil(total / DRAIN_TICKS));
      while (take > 0 && queue.length) {
        var it = queue[0];
        var n = Math.min(take, it.text.length);
        var part = it.text.slice(0, n);
        it.text = it.text.slice(n);
        if (!it.text) queue.shift();
        emitText(it.index, part);
        take -= n;
      }
    }

    function handleEvent(raw) {
      var data = "";
      raw.split(/\r?\n/).forEach(function (line) {
        if (line.indexOf("data:") === 0) data += line.slice(5).trim();
      });
      if (!data) return;

      var j = null;
      try { j = JSON.parse(data); } catch (e) {}
      if (!j) return;

      // 文本增量
      if (j.type === "content_block_delta" && j.delta && j.delta.type === "text_delta" && typeof j.delta.text === "string") {
        if (!smoothing && j.delta.text.length >= BURST_MIN) smoothing = true;
        if (smoothing && j.delta.text) {
          queue.push({ index: j.index, text: j.delta.text });
          return;
        }
        flushAll();
        send(j.type, j);
        return;
      }

      // 其它事件：先把队列铺完，保持顺序
      flushAll();
      send(j.type || "message", j);
    }

    return new ReadableStream({
      start: function (c) {
        ctrl = c;
        timer = setInterval(tick, TICK_MS);
        (async function () {
          var buffer = "";
          try {
            while (true) {
              var r = await reader.read();
              if (r.done) break;
              buffer += decoder.decode(r.value, { stream: true });
              var cut;
              while ((cut = buffer.search(/\r?\n\r?\n/)) >= 0) {
                var raw = buffer.slice(0, cut);
                buffer = buffer.slice(cut).replace(/^\r?\n\r?\n/, "");
                if (raw.trim()) handleEvent(raw);
              }
            }
            if (buffer.trim()) handleEvent(buffer);
          } catch (e) {
          } finally {
            flushAll();
            clearInterval(timer);
            try { ctrl.close(); } catch (e) {}
          }
        })();
      },
      cancel: function (reason) {
        clearInterval(timer);
        try { reader.cancel(reason); } catch (e) {}
      }
    });
  }

  var nativeFetch = window.fetch.bind(window);
  window.fetch = function (input, init) {
    var url = typeof input === "string" ? input : (input && input.url) || "";
    var isApi = url.indexOf("/v1/") >= 0;
    if (!isApi) return nativeFetch(input, init);

    return nativeFetch(input, init).then(function (res) {
      if (!res || !isEventStream(res) || !res.body) return res;
      try {
        var headers = new Headers(res.headers);
        headers.delete("content-length");
        return new Response(smooth(res.body), {
          status: res.status,
          statusText: res.statusText,
          headers: headers
        });
      } catch (e) {
        return res;
      }
    });
  };
})();
