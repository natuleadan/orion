  function buildCurl(method, url, headers, body) {
    var parts = ["curl -X " + method.toUpperCase() + " '" + url.replace(/'/g, "'\\''") + "'"];
    Object.keys(headers).forEach(function (k) {
      parts.push("  -H '" + k + ": " + headers[k].replace(/'/g, "'\\''") + "'");
    });
    if (body) parts.push("  -d '" + body.replace(/'/g, "'\\''") + "'");
    return parts.join(" \\\n");
  }

  function buildFetch(method, url, headers, body) {
    var h = Object.keys(headers).length ? ",\n  headers: " + JSON.stringify(headers, null, 2) : "";
    var b = body ? ",\n  body: '" + body.replace(/'/g, "\\'") + "'" : "";
    return "fetch('" + url + "', {\n  method: '" + method.toUpperCase() + "'" + h + b + "\n});";
  }

  function buildRuby(method, url, headers, body) {
    var lines = ["require 'net/http'", "require 'uri'", "uri = URI('" + url.replace(/'/g, "\'") + "')"];
    lines.push("req = Net::HTTP::" + method.charAt(0).toUpperCase() + method.slice(1).toLowerCase() + ".new(uri)");
    Object.keys(headers).forEach(function (k) { lines.push("req['" + k.replace(/'/g, "\'") + "'] = '" + headers[k].replace(/'/g, "\'") + "'"); });
    if (body) lines.push("req.body = '" + body.replace(/'/g, "\'") + "'");
    lines.push("res = Net::HTTP.start(uri.hostname, uri.port, use_ssl: uri.scheme == 'https') { |http| http.request(req) }");
    lines.push("puts res.code");
    lines.push("puts res.body");
    return lines.join("\n");
  }

  function buildPhp(method, url, headers, body) {
    var lines = ["$ch = curl_init('" + url.replace(/'/g, "\'") + "');", "curl_setopt($ch, CURLOPT_CUSTOMREQUEST, '" + method.toUpperCase() + "');"];
    if (Object.keys(headers).length) {
      var hs = Object.keys(headers).map(function (k) { return "'" + k + ": " + headers[k].replace(/'/g, "\'") + "'"; }).join(", ");
      lines.push("curl_setopt($ch, CURLOPT_HTTPHEADER, [" + hs + "]);");
    }
    if (body) lines.push("curl_setopt($ch, CURLOPT_POSTFIELDS, '" + body.replace(/'/g, "\'") + "');");
    lines.push("curl_setopt($ch, CURLOPT_RETURNTRANSFER, true);");
    lines.push("$resp = curl_exec($ch);");
    lines.push('echo curl_getinfo($ch, CURLINFO_HTTP_CODE) . "\n" . $resp;');
    return lines.join("\n");
  }

  function buildGo(method, url, headers, body) {
    var NL = String.fromCharCode(10), TAB = String.fromCharCode(9), Q = String.fromCharCode(34);
    var out = "package main" + NL + NL + "import (" + NL + TAB + Q + "fmt" + Q + NL + TAB + Q + "io" + Q + NL + TAB + Q + "net/http" + Q + NL + TAB + Q + "strings" + Q + NL + ")" + NL + NL + "func main() {" + NL;
    out += TAB + "body := strings.NewReader(" + JSON.stringify(body || "") + ")" + NL;
    out += TAB + "req, _ := http.NewRequest(" + JSON.stringify(method.toUpperCase()) + ", " + JSON.stringify(url) + ", body)" + NL;
    Object.keys(headers).forEach(function (k) {
      out += TAB + "req.Header.Set(" + JSON.stringify(k) + ", " + JSON.stringify(headers[k]) + ")" + NL;
    });
    out += TAB + "resp, err := http.DefaultClient.Do(req)" + NL + TAB + "if err != nil { panic(err) }" + NL + TAB + "defer resp.Body.Close()" + NL + TAB + "b, _ := io.ReadAll(resp.Body)" + NL + TAB + "fmt.Println(resp.Status)" + NL + TAB + "fmt.Println(string(b))" + NL + "}" + NL;
    return out;
  }

  function buildJava(method, url, headers, body) {
    var NL = String.fromCharCode(10);
    var out = "import java.net.URI;" + NL + "import java.net.http.*;" + NL + NL + "var client = HttpClient.newHttpClient();" + NL;
    out += "var req = HttpRequest.newBuilder(URI.create(" + JSON.stringify(url) + "))" + NL;
    out += "  .method(" + JSON.stringify(method.toUpperCase()) + ", HttpRequest.BodyPublishers.ofString(" + JSON.stringify(body || "") + "))" + NL;
    Object.keys(headers).forEach(function (k) {
      out += "  .header(" + JSON.stringify(k) + ", " + JSON.stringify(headers[k]) + ")" + NL;
    });
    out += "  .build();" + NL + "var resp = client.send(req, HttpResponse.BodyHandlers.ofString());" + NL + "System.out.println(resp.statusCode());" + NL + "System.out.println(resp.body());" + NL;
    return out;
  }

  function buildWget(method, url, headers, body) {
    var NL = String.fromCharCode(10);
    var out = "wget --method=" + method.toUpperCase() + " " + JSON.stringify(url);
    Object.keys(headers).forEach(function (k) { out += " " + NL + "  --header=" + JSON.stringify(k + ": " + headers[k]); });
    if (body) out += " " + NL + "  --body-data=" + JSON.stringify(body);
    return out;
  }

  function buildHttp11(method, url, headers, body) {
    var NL = String.fromCharCode(10);
    var p = url.replace(/^https?:\/\/[^/]+/, "") || "/";
    var out = method.toUpperCase() + " " + p + " HTTP/1.1" + NL;
    Object.keys(headers).forEach(function (k) { out += k + ": " + headers[k] + NL; });
    if (body) out += NL + body;
    return out;
  }

  function buildCsharp(method, url, headers, body) {
    var NL = String.fromCharCode(10);
    var out = "using var client = new HttpClient();" + NL;
    out += "var req = new HttpRequestMessage(HttpMethod." + method.charAt(0).toUpperCase() + method.slice(1).toLowerCase() + ", " + JSON.stringify(url) + ");" + NL;
    Object.keys(headers).forEach(function (k) { out += "req.Headers.Add(" + JSON.stringify(k) + ", " + JSON.stringify(headers[k]) + ");" + NL; });
    if (body) out += "req.Content = new StringContent(" + JSON.stringify(body) + ");" + NL;
    out += "var resp = await client.SendAsync(req);";
    return out;
  }

  function buildFsharp(method, url, headers, body) {
    var NL = String.fromCharCode(10);
    return "open System.Net.Http" + NL + "use client = new HttpClient()" + NL + "let resp = client." + method.charAt(0).toUpperCase() + method.slice(1).toLowerCase() + "Async(" + JSON.stringify(url) + ") |> Async.AwaitTask |> Async.RunSynchronously";
  }

  function buildDart(method, url, headers, body) {
    var NL = String.fromCharCode(10);
    var out = "import 'package:http/http.dart' as http;" + NL + NL;
    out += "final req = http.Request(" + JSON.stringify(method.toUpperCase()) + ", Uri.parse(" + JSON.stringify(url) + "));" + NL;
    Object.keys(headers).forEach(function (k) { out += "req.headers[" + JSON.stringify(k) + "] = " + JSON.stringify(headers[k]) + ";" + NL; });
    out += "final resp = await req.send();";
    return out;
  }

  function buildXhr(method, url, headers, body) {
    var NL = String.fromCharCode(10);
    var out = "const xhr = new XMLHttpRequest();" + NL + "xhr.open(" + JSON.stringify(method.toUpperCase()) + ", " + JSON.stringify(url) + ");" + NL;
    Object.keys(headers).forEach(function (k) { out += "xhr.setRequestHeader(" + JSON.stringify(k) + ", " + JSON.stringify(headers[k]) + ");" + NL; });
    out += "xhr.send(" + JSON.stringify(body || "") + ");";
    return out;
  }

  function buildPowershell(method, url, headers, body) {
    var NL = String.fromCharCode(10);
    var out = "Invoke-RestMethod -Method " + method.toUpperCase() + " -Uri " + JSON.stringify(url);
    if (Object.keys(headers).length) out += " -Headers " + JSON.stringify(headers).replace(/"/g, "'");
    if (body) out += " -Body " + JSON.stringify(body).replace(/"/g, "'");
    return out + NL;
  }

  function buildHttpclientPy(method, url, headers, body) {
    var NL = String.fromCharCode(10);
    return "import http.client, urllib.parse" + NL + "u = urllib.parse.urlparse(" + JSON.stringify(url) + ")" + NL + "c = http.client.HTTPSConnection(u.hostname)" + NL + "c.request(" + JSON.stringify(method.toUpperCase()) + ", u.path or \"/\")" + NL + "print(c.getresponse().status)";
  }

  function buildSwift(method, url, headers, body) {
    var NL = String.fromCharCode(10);
    var out = "var req = URLRequest(url: URL(string: " + JSON.stringify(url) + ")!)" + NL;
    out += "req.httpMethod = " + JSON.stringify(method.toUpperCase()) + NL;
    Object.keys(headers).forEach(function (k) { out += "req.setValue(" + JSON.stringify(headers[k]) + ", forHTTPHeaderField: " + JSON.stringify(k) + ")" + NL; });
    out += "let (data, _) = try await URLSession.shared.data(for: req)";
    return out;
  }

  function buildObjc(method, url, headers, body) {
    var NL = String.fromCharCode(10);
    return "NSURL *u = [NSURL URLWithString:@" + JSON.stringify(url).slice(1, -1) + "];" + NL + "NSMutableURLRequest *req = [NSMutableURLRequest requestWithURL:u];" + NL + "req.HTTPMethod = @" + JSON.stringify(method.toUpperCase()).slice(1, -1) + ";";
  }

  function buildAsynchttpJava(method, url, headers, body) {
    var NL = String.fromCharCode(10);
    return "AsyncHttpClient client = Dsl.asyncHttpClient();" + NL + "BoundRequestBuilder req = client.prepare(" + JSON.stringify(method.toUpperCase()) + ", " + JSON.stringify(url) + ");" + NL + "Response resp = req.execute().toCompletableFuture().join();";
  }

  function buildCLib(method, url, headers, body) {
    var NL = String.fromCharCode(10);
    var out = "CURL *h = curl_easy_init();" + NL + "curl_easy_setopt(h, CURLOPT_URL, " + JSON.stringify(url) + ");" + NL;
    out += "curl_easy_setopt(h, CURLOPT_CUSTOMREQUEST, " + JSON.stringify(method.toUpperCase()) + ");" + NL;
    if (body) out += "curl_easy_setopt(h, CURLOPT_POSTFIELDS, " + JSON.stringify(body) + ");" + NL;
    return out + "curl_easy_perform(h); curl_easy_cleanup(h);";
  }

  function buildCsharpAlt(method, url, headers, body) {
    var NL = String.fromCharCode(10);
    var out = "var client = new System.Net.Http.HttpClient();" + NL;
    out += "var request = new System.Net.Http.HttpRequestMessage(System.Net.Http.HttpMethod." + method.charAt(0).toUpperCase() + method.slice(1).toLowerCase() + ", " + JSON.stringify(url) + ");" + NL;
    if (body) out += "request.Content = new StringContent(" + JSON.stringify(body) + ");" + NL;
    return out + "var response = await client.SendAsync(request);";
  }

  function buildClojure(method, url, headers, body) {
    var NL = String.fromCharCode(10);
    var out = "(require '[clojure.java.io :as io])" + NL + "(let [u (java.net.URI/create " + JSON.stringify(url) + ")" + NL;
    out += "      conn (java.net.HttpURLConnection/.openConnection (.toURL u))]" + NL;
    return out + "  (.setRequestMethod conn " + JSON.stringify(method.toUpperCase()) + ") (.connect conn))";
  }

  function buildJavaClient(method, url, headers, body) {
    var NL = String.fromCharCode(10);
    var out = "var request = HttpRequest.newBuilder(URI.create(" + JSON.stringify(url) + "))" + NL;
    out += "  .method(" + JSON.stringify(method.toUpperCase()) + ", HttpRequest.BodyPublishers.ofString(" + JSON.stringify(body || "") + "))" + NL;
    return out + "  .build(); var response = HttpClient.newHttpClient().send(request, HttpResponse.BodyHandlers.ofString());";
  }

  function buildJavaClientAlt(method, url, headers, body) {
    var NL = String.fromCharCode(10);
    var out = "var conn = (HttpURLConnection) new URL(" + JSON.stringify(url) + ").openConnection();" + NL;
    return out + "conn.setRequestMethod(" + JSON.stringify(method.toUpperCase()) + "); conn.connect();";
  }

  function buildJsClient(method, url, headers, body) {
    return "await " + JSON.stringify(url) + ", { method: " + JSON.stringify(method.toUpperCase()) + ", headers: " + JSON.stringify(headers) + (body ? ", body: " + JSON.stringify(body) : "") + " };";
  }

  function buildDomClient(method, url, headers, body) {
    var out = "const req = new XMLHttpRequest(); req.open(" + JSON.stringify(method.toUpperCase()) + ", " + JSON.stringify(url) + ");";
    Object.keys(headers).forEach(function (k) { out += " req.setRequestHeader(" + JSON.stringify(k) + ", " + JSON.stringify(headers[k]) + ");"; });
    return out + " req.send(" + JSON.stringify(body || "") + ");";
  }

  function buildFetchWrapper(method, url, headers, body) {
    return "const res = await fetch(" + JSON.stringify(url) + ", { method: " + JSON.stringify(method.toUpperCase()) + ", headers: " + JSON.stringify(headers) + (body ? ", body: " + JSON.stringify(body) : "") + " });";
  }

  function buildJulia(method, url, headers, body) {
    var NL = String.fromCharCode(10);
    return "using HTTP" + NL + "resp = HTTP.request(" + JSON.stringify(method.toUpperCase()) + ", " + JSON.stringify(url) + ", [" + Object.keys(headers).map(function (k) { return JSON.stringify(k + " => " + headers[k]); }).join(", ") + "]" + (body ? ", " + JSON.stringify(body) : "") + ")";
  }

  function buildKotlin(method, url, headers, body) {
    var NL = String.fromCharCode(10);
    var out = "val client = java.net.http.HttpClient.newHttpClient()" + NL;
    out += "val req = java.net.http.HttpRequest.newBuilder(java.net.URI.create(" + JSON.stringify(url) + "))" + NL;
    return out + "  .method(" + JSON.stringify(method.toUpperCase()) + ", java.net.http.HttpRequest.BodyPublishers.ofString(" + JSON.stringify(body || "") + ")).build()" + NL + "val res = client.send(req, java.net.http.HttpResponse.BodyHandlers.ofString())";
  }

  function buildNodeClient(method, url, headers, body) {
    var NL = String.fromCharCode(10);
    return "const res = await fetch(" + JSON.stringify(url) + ", { method: " + JSON.stringify(method.toUpperCase()) + ", headers: " + JSON.stringify(headers) + (body ? ", body: " + JSON.stringify(body) : "") + " });" + NL + "console.log(res.status, await res.text());";
  }

  function buildNodeNative(method, url, headers, body) {
    var NL = String.fromCharCode(10);
    var out = "const http = require('node:http');" + NL + "const req = http.request(" + JSON.stringify(url) + ", { method: " + JSON.stringify(method.toUpperCase()) + ", headers: " + JSON.stringify(headers) + " }," + NL;
    return out + "  function (res) { let data = ''; res.on('data', function (c) { data += c; }); });" + NL + (body ? "req.write(" + JSON.stringify(body) + ");" + NL : "") + "req.end();";
  }

  function buildOcaml(method, url, headers, body) {
    return "let response = Http_client.call " + JSON.stringify(method.toUpperCase()) + " (Uri.of_string " + JSON.stringify(url) + ") in";
  }

  function buildPhpClient(method, url, headers, body) {
    var NL = String.fromCharCode(10);
    return "$ctx = stream_context_create(['http' => ['method' => " + JSON.stringify(method.toUpperCase()) + ", 'header' => " + JSON.stringify(Object.keys(headers).map(function (k) { return k + ": " + headers[k]; }).join("\r\n")) + "]]);" + NL + "$out = file_get_contents(" + JSON.stringify(url) + ", false, $ctx);";
  }

  function buildPhpFramework(method, url, headers, body) {
    var NL = String.fromCharCode(10);
    return "$response = $http->request(" + JSON.stringify(method.toUpperCase()) + ", " + JSON.stringify(url) + ", ['headers' => " + JSON.stringify(headers) + (body ? ", 'body' => " + JSON.stringify(body) : "") + "]);" + NL + "echo $response->getStatusCode();";
  }

  function buildPythonClient(method, url, headers, body) {
    var NL = String.fromCharCode(10);
    return "import urllib.request" + NL + "req = urllib.request.Request(" + JSON.stringify(url) + ", data=" + (body ? JSON.stringify(body).replace(/^"|"$/g, '').replace(/\\"/g, '"') + ".encode()" : "None") + ", headers=" + JSON.stringify(headers) + ", method=" + JSON.stringify(method.toUpperCase()) + ")" + NL + "with urllib.request.urlopen(req) as res: print(res.status, res.read().decode())";
  }

  function buildPythonSync(method, url, headers, body) {
    var NL = String.fromCharCode(10);
    return "with http.client.HTTPSConnection(" + JSON.stringify(url.split('/')[2] || "localhost") + ") as conn:" + NL + "    conn.request(" + JSON.stringify(method.toUpperCase()) + ", " + JSON.stringify(url.replace(/^https?:\/\/[^/]+/, '') || '/') + ", " + (body ? JSON.stringify(body) : "None") + ", " + JSON.stringify(headers) + ")" + NL + "    res = conn.getresponse(); print(res.status, res.read().decode())";
  }

  function buildPythonAsync(method, url, headers, body) {
    var NL = String.fromCharCode(10);
    return "async with AsyncSession() as session:" + NL + "    async with session.request(" + JSON.stringify(method.toUpperCase()) + ", " + JSON.stringify(url) + ", headers=" + JSON.stringify(headers) + ") as res:" + NL + "        print(res.status, await res.text())";
  }

  function buildPythonAio(method, url, headers, body) {
    var NL = String.fromCharCode(10);
    return "async with AsyncApiClient() as client:" + NL + "    res = await client.request(" + JSON.stringify(method.toUpperCase()) + ", " + JSON.stringify(url) + ", headers=" + JSON.stringify(headers) + ")" + NL + "    print(res.status_code, res.text)";
  }

  function buildR(method, url, headers, body) {
    var NL = String.fromCharCode(10);
    return "library(http_client)" + NL + "req <- request(" + JSON.stringify(url) + ") |> req_method(" + JSON.stringify(method.toUpperCase()) + ")" + NL + "resp <- req_perform(req); cat(resp_status_code(resp))";
  }

  function buildRustClient(method, url, headers, body) {
    var NL = String.fromCharCode(10);
    return "let client = Client::new();" + NL + "let resp = client.request(Method::" + method.toUpperCase() + ", " + JSON.stringify(url) + ")" + NL + "    .headers(headers).body(" + JSON.stringify(body || "") + ").send().await?;";
  }

  function buildShellClient(method, url, headers, body) {
    var NL = String.fromCharCode(10);
    var out = "http " + method.toUpperCase() + " " + JSON.stringify(url);
    Object.keys(headers).forEach(function (k) { out += " " + JSON.stringify(k + ":" + headers[k]); });
    if (body) out += " " + JSON.stringify(body);
    return out;
  }

  var CLIENTS = [
    { group: "C#", id: "csharp/httpclient", label: "HttpClient", build: buildCsharp },
    { group: "Dart", id: "dart/http", label: "Http", build: buildDart },
    { group: "F#", id: "fsharp/httpclient", label: "HttpClient", build: buildFsharp },
    { group: "Go", id: "go/native", label: "NewRequest", build: buildGo },
    { group: "HTTP", id: "http/http1.1", label: "HTTP/1.1", build: buildHttp11 },
    { group: "Java", id: "java/asynchttp", label: "AsyncHttp", build: buildAsynchttpJava },
    { group: "Java", id: "java/nethttp", label: "java.net.http", build: buildJava },
    { group: "JavaScript", id: "js/fetch", label: "Fetch", build: buildFetch },
    { group: "JavaScript", id: "js/xhr", label: "XHR", build: buildXhr },
    { group: "Node.js", id: "node/fetch", label: "Fetch", build: buildFetch },
    { group: "Objective-C", id: "objc/http-client", label: "HTTP client (Objective-C)", build: buildObjc },
    { group: "PHP", id: "php/curl", label: "cURL", build: buildPhp },
    { group: "PowerShell", id: "powershell/http-client", label: "HTTP client (PowerShell)", build: buildWebrequest },
    { group: "PowerShell", id: "powershell/http-client-alt", label: "HTTP client (PowerShell) alt", build: buildPowershell },
    { group: "Python", id: "python/python3", label: "http.client", build: buildHttpclientPy },
    { group: "Ruby", id: "ruby/native", label: "net::http", build: buildRuby },
    { group: "Shell", id: "shell/curl", label: "Curl", build: buildCurl },
    { group: "Shell", id: "shell/wget", label: "Wget", build: buildWget },
    { group: "Swift", id: "swift/http-client", label: "HTTP client (Swift)", build: buildSwift },
    { group: "C", id: "c/http-client", label: "HTTP client (C)", build: buildCLib },
    { group: "C#", id: "csharp/http-client-alt", label: "HTTP client (C#) alt", build: buildCsharpAlt },
    { group: "Clojure", id: "clojure/http-client", label: "HTTP client (Clojure)", build: buildClojure },
    { group: "Java", id: "java/http-client", label: "HTTP client (Java)", build: buildJavaClient },
    { group: "Java", id: "java/http-client-alt", label: "HTTP client (Java) alt", build: buildJavaClientAlt },
    { group: "JavaScript", id: "js/http-client", label: "HTTP client (JavaScript)", build: buildJsClient },
    { group: "JavaScript", id: "js/dom-client", label: "HTTP client (DOM)", build: buildDomClient },
    { group: "JavaScript", id: "js/fetch-wrapper", label: "Fetch wrapper", build: buildFetchWrapper },
    { group: "Julia", id: "julia/http-client", label: "HTTP client (Julia)", build: buildJulia },
    { group: "Kotlin", id: "kotlin/http-client", label: "HTTP client (Kotlin)", build: buildKotlin },
    { group: "Node.js", id: "node/http-client", label: "HTTP client (Node.js)", build: buildNodeClient },
    { group: "Node.js", id: "node/fetch-wrapper", label: "Fetch wrapper (Node.js)", build: buildFetchWrapper },
    { group: "Node.js", id: "node/native-client", label: "HTTP client (Node.js) alt", build: buildNodeNative },
    { group: "OCaml", id: "ocaml/http-client", label: "HTTP client (OCaml)", build: buildOcaml },
    { group: "PHP", id: "php/http-client", label: "HTTP client (PHP)", build: buildPhpClient },
    { group: "PHP", id: "php/http-framework", label: "HTTP client (PHP) framework", build: buildPhpFramework },
    { group: "Python", id: "python/http-client", label: "HTTP client (Python)", build: buildPythonClient },
    { group: "Python", id: "python/http-client-sync", label: "HTTP client (Python) sync", build: buildPythonSync },
    { group: "Python", id: "python/http-client-async", label: "HTTP client (Python) async", build: buildPythonAsync },
    { group: "Python", id: "python/aio-client", label: "HTTP client (Python) aio", build: buildPythonAio },
    { group: "R", id: "r/http-client", label: "HTTP client (R)", build: buildR },
    { group: "Rust", id: "rust/http-client", label: "HTTP client (Rust)", build: buildRustClient },
    { group: "Shell", id: "shell/http-client", label: "HTTP client (Shell)", build: buildShellClient },
  ];

  function buildJsAlt3(method, url, headers, body) {
    var out = "const data = await $fetch(" + JSON.stringify(url) + ", { method: " + JSON.stringify(method.toUpperCase());
    if (Object.keys(headers).length) out += ", headers: " + JSON.stringify(headers);
    if (body) out += ", body: " + JSON.stringify(body);
    return out + " });";
  }

  function buildWebrequest(method, url, headers, body) {
    var NL = String.fromCharCode(10);
    var out = "$resp = Invoke-WebRequest -Method " + method.toUpperCase() + " -Uri " + JSON.stringify(url);
    if (Object.keys(headers).length) out += " -Headers " + JSON.stringify(headers).replace(/"/g, "'");
    if (body) out += " -Body " + JSON.stringify(body).replace(/"/g, "'");
    return out + NL;
  }
