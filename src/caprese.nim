# Copyright (c) 2022 zenywallet

when not compileOption("threads"):
  {.error: "requires --threads:on option.".}

when isMainModule:
  {.define: DYNAMIC_FILES.}

import std/macros
import std/nativesockets
import std/os
export nativesockets
export os

import caprese/server as serverlib
import caprese/contents
import caprese/files
import caprese/statuscode
import caprese/queue
import caprese/ipfilter
import caprese/config
export serverlib
export contents
export files
export statuscode
export queue
export ipfilter
export config

var workerNum = 0

var joli_serverStmt {.compileTime.} = newStmtList()

macro joli_addServer*(bindAddress: string, port: uint16, reuse: bool, unix: bool, ssl: bool, body: untyped): untyped =
  quote do:
    discard

template joli_serverTmpl(bindAddress, port, reuse, unix, ssl: typed, body: untyped) {.dirty.} =
  discard joli_serverStmt.add quote do:
    joli_addServer(`bindAddress`, `port`, `reuse`, `unix`, `ssl`, `body`)

macro joli_addWorker*(num: int, body: untyped): untyped =
  quote do:
    discard

template joli_workerTmpl(num: typed, body: untyped) {.dirty.} =
  discard joli_serverStmt.add quote do:
    joli_addWorker(`num`, `body`)

macro base*(body: untyped): untyped =
  discard serverStmt.add body

var serverTmplId {.compileTime.}: int = 0
var countServerModule* {.compileTime.}: int = 0
var countMainServerModule* {.compileTime.}: int = 0
var countTotalServerModule* {.compileTime.}: int = 0
var serverStartExist* {.compileTime.}: bool = false

#macro server*(ssl: bool, ip: string, port: uint16, body: untyped): untyped =
#macro server*(ssl: bool, ip: string, port: uint16, reuse: bool, body: untyped): untyped =
macro server*(ssl: bool, ip: string, port: uint16, args: varargs[untyped]): untyped =
  var reuse, body: NimNode
  if args.len == 1:
    reuse = quote do: cfg.reusePort
    body = args[0]
  elif args.len == 2:
    reuse = args[0]
    body = args[1]
  else:
    macros.error("server parameters", args)
  joli_serverTmpl(ip, port, reuse, false, ssl, body)
  searchServerNode(body)
  inc(serverTmplId)
  var serverTmpl = ident("joli2_server_" & $serverTmplId)
  serverStmt.add quote do: `serverTmpl`()
  var lastServerModuleMacro = genSym(nskMacro, "lastServerModuleMacro")
  quote do:
    template `serverTmpl`*() =
      echo "server: ", `ip`, ":", `port`, (if `ssl`: " SSL" else: "")
      addServer(`ip`, `port`, `reuse`, false, `ssl`, `body`)

    when not declared(parseServerModuleMacro):
      macro parseServerModuleMacro() =
        const info = instantiationInfo(fullPaths = true)
        const src = staticRead(info.filename)
        let n = parseStmt(src)
        for i in 0..<n.len:
          if n[i].kind in {nnkCall, nnkCommand}:
            let s = if n[i][0].kind == nnkDotExpr:
              n[i][0][1].repr
            else:
              n[i][0].repr
            if s == "server" or s == "serverHttp" or s == "serverHttps":
              inc(countTotalServerModule)
              when isMainModule:
                inc(countMainServerModule)
            elif s == "serverStart":
              serverStartExist = true
      parseServerModuleMacro()
    when isMainModule:
      macro `lastServerModuleMacro`(): untyped =
        inc(countServerModule)
        if not serverStartExist and countServerModule == countMainServerModule:
          result = quote do:
            serverStart()
      `lastServerModuleMacro`()

#macro server*(ip: string, port: uint16, body: untyped): untyped =
#macro server*(ip: string, port: uint16, reuse: bool, body: untyped): untyped =
macro server*(ip: string, port: uint16, args: varargs[untyped]): untyped =
  var reuse, body: NimNode
  if args.len == 1:
    reuse = quote do: cfg.reusePort
    body = args[0]
  elif args.len == 2:
    reuse = args[0]
    body = args[1]
  else:
    macros.error("server parameters", args)
  joli_serverTmpl(ip, port, reuse, false, false, body)
  searchServerNode(body)
  inc(serverTmplId)
  var serverTmpl = ident("joli2_server_" & $serverTmplId)
  serverStmt.add quote do: `serverTmpl`()
  var lastServerModuleMacro = genSym(nskMacro, "lastServerModuleMacro")
  quote do:
    template `serverTmpl`*() =
      echo "server: ", `ip`, ":", `port`
      addServer(`ip`, `port`, `reuse`, false, false, `body`)

    when not declared(parseServerModuleMacro):
      macro parseServerModuleMacro() =
        const info = instantiationInfo(fullPaths = true)
        const src = staticRead(info.filename)
        let n = parseStmt(src)
        for i in 0..<n.len:
          if n[i].kind in {nnkCall, nnkCommand}:
            let s = if n[i][0].kind == nnkDotExpr:
              n[i][0][1].repr
            else:
              n[i][0].repr
            if s == "server" or s == "serverHttp" or s == "serverHttps":
              inc(countTotalServerModule)
              when isMainModule:
                inc(countMainServerModule)
            elif s == "serverStart":
              serverStartExist = true
      parseServerModuleMacro()
    when isMainModule:
      macro `lastServerModuleMacro`(): untyped =
        inc(countServerModule)
        if not serverStartExist and countServerModule == countMainServerModule:
          result = quote do:
            serverStart()
      `lastServerModuleMacro`()

macro server*(unix: string, body: untyped): untyped =
  var reuse = quote do: cfg.reusePort
  joli_serverTmpl(unix, 0, reuse, true, false, body)
  searchServerNode(body)
  inc(serverTmplId)
  var serverTmpl = ident("joli2_server_" & $serverTmplId)
  serverStmt.add quote do: `serverTmpl`()
  var lastServerModuleMacro = genSym(nskMacro, "lastServerModuleMacro")
  quote do:
    template `serverTmpl`*() =
      echo "server: unix:", `unix`
      addServer(`unix`, 0, `reuse`, true, false, `body`)

    when not declared(parseServerModuleMacro):
      macro parseServerModuleMacro() =
        const info = instantiationInfo(fullPaths = true)
        const src = staticRead(info.filename)
        let n = parseStmt(src)
        for i in 0..<n.len:
          if n[i].kind in {nnkCall, nnkCommand}:
            let s = if n[i][0].kind == nnkDotExpr:
              n[i][0][1].repr
            else:
              n[i][0].repr
            if s == "server" or s == "serverHttp" or s == "serverHttps":
              inc(countTotalServerModule)
              when isMainModule:
                inc(countMainServerModule)
            elif s == "serverStart":
              serverStartExist = true
      parseServerModuleMacro()
    when isMainModule:
      macro `lastServerModuleMacro`(): untyped =
        inc(countServerModule)
        if not serverStartExist and countServerModule == countMainServerModule:
          result = quote do:
            serverStart()
      `lastServerModuleMacro`()

macro server*(unix: string, reuse: bool, body: untyped): untyped =
  joli_serverTmpl(unix, 0, reuse, true, false, body)
  searchServerNode(body)
  inc(serverTmplId)
  var serverTmpl = ident("joli2_server_" & $serverTmplId)
  serverStmt.add quote do: `serverTmpl`()
  var lastServerModuleMacro = genSym(nskMacro, "lastServerModuleMacro")
  quote do:
    template `serverTmpl`*() =
      echo "server: unix:", `unix`
      addServer(`unix`, 0, `reuse`, true, false, `body`)

    when not declared(parseServerModuleMacro):
      macro parseServerModuleMacro() =
        const info = instantiationInfo(fullPaths = true)
        const src = staticRead(info.filename)
        let n = parseStmt(src)
        for i in 0..<n.len:
          if n[i].kind in {nnkCall, nnkCommand}:
            let s = if n[i][0].kind == nnkDotExpr:
              n[i][0][1].repr
            else:
              n[i][0].repr
            if s == "server" or s == "serverHttp" or s == "serverHttps":
              inc(countTotalServerModule)
              when isMainModule:
                inc(countMainServerModule)
            elif s == "serverStart":
              serverStartExist = true
      parseServerModuleMacro()
    when isMainModule:
      macro `lastServerModuleMacro`(): untyped =
        inc(countServerModule)
        if not serverStartExist and countServerModule == countMainServerModule:
          result = quote do:
            serverStart()
      `lastServerModuleMacro`()

template serverHttp*(ip: string, body: untyped) =
  server(false, ip, 80, body)

template serverHttps*(ip: string, body: untyped) =
  server(true, ip, 443, body)

var workerThreadWaitProc: seq[proc()]

macro worker*(num: int, body: untyped): untyped =
  joli_workerTmpl(num, body)
  var workerRootBlockBody = nnkStmtList.newTree(
    nnkBlockStmt.newTree(
      newIdentNode("workerRoot"),
      body
    )
  )
  var threadId = newIdentNode("threadId")
  discard serverStmt.add quote do:
    atomicInc(workerNum, `num`)
    var workerThreads = newSeq[Thread[int]](`num`)
    block:
      proc workerProc(`threadId`: int) {.thread.} = `workerRootBlockBody`
      for i in 0..<`num`:
        createThread(workerThreads[i], workerProc, i)
    workerThreadWaitProc.add proc() =
      joinThreads(workerThreads)

#template worker*(body: untyped) = worker(1, body)
template worker1*(body: untyped) = worker(1, body)

template workerStart*() =
  when not initServerFlag:
    initCfg()
    serverConfigMacro()
    init()
    serverMacro()
  for i in countdown(workerThreadWaitProc.high, 0):
    workerThreadWaitProc[i]()

type
  Pendings*[T] = Queue[tuple[cid: ClientId, data: T]]

template newPending*[T](pendingQueue: var Pendings[T], limit: int) =
  pendingQueue.init(limit)
  onQuit:
    pendingQueue.drop()

macro pendingBody*[T](reqs: var Queue[tuple[cid: ClientId, data: T]], data: T): untyped =
  quote do:
    proc pendingProc(): SendResult {.discardable.} =
      when not declared(client):
        {.error: "ClientId of pending can be ommitted only in server blocks.".}
      let cid = client.markPending()
      if `reqs`.send((cid, `data`)):
        SendResult.Pending
      else:
        SendResult.Error

template pending*[T](reqs: var Queue[tuple[cid: ClientId, data: T]], data: T): SendResult {.dirty.} =
  block:
    when not declared(client):
      {.error: "ClientId of pending can be ommitted only in server blocks.".}
    pendingBody(reqs, data)
    pendingProc()

proc pending*[T](reqs: var Queue[tuple[cid: ClientId, data: T]], req: tuple[cid: ClientId, data: T]): SendResult {.inline, discardable.} =
  if reqs.send(req):
    SendResult.Pending
  else:
    SendResult.Error

proc pending*[T](reqs: var Queue[tuple[cid: ClientId, data: T]], cid: ClientId, data: T): SendResult {.inline, discardable.} =
  if reqs.send((cid, data)):
    SendResult.Pending
  else:
    SendResult.Error

template exitWorker*() = break workerRoot

template getPending*(reqs: auto): auto =
  let ret = reqs.recv()
  if not active: exitWorker()
  ret

template recvLoop*(reqs: auto, body: untyped) =
  while true:
    let req {.inject.} = reqs.getPending()
    body

template recvLoop*(reqs: auto, req: untyped, body: untyped) =
  while true:
    let req {.inject.} = reqs.getPending()
    body

template onRecv*(reqs: auto, body: untyped) = recvLoop(reqs, body)

template onRecv*(reqs: auto, req: untyped, body: untyped) = recvLoop(reqs, req, body)

macro onListenComplete*(body: untyped): untyped =
  discard onListenCompleteStmt.add body


when isMainModule:
  when defined(EXAMPLE1):
    server(ssl = true, ip = "0.0.0.0", port = 8009):
      routes:
        get "/":
          send("Hello!".addHeader())

        send("Not Found".addHeader(Status404))

    serverStart()

  elif defined(EXAMPLE2):
    type
      CipherContext = object
        encryptVector: array[16, byte]
        decryptVector: array[16, byte]
        key: array[140, uint32]

      ClientExt {.clientExt.} = object
        cipherCtx: CipherContext

    proc cipherInit(ctx: var CipherContext) =
      zeroMem(addr ctx, sizeof(CipherContext))
      echo "ctx=", ctx

    server(ssl = true, ip = "0.0.0.0", port = 8009):
      routes:
        stream "/":
          onOpen:
            cipherInit(client.cipherCtx)

        get "/":
          """<script>new WebSocket("wss://localhost:8009")</script>""".addHeader.send

        send("Not Found".addHeader(Status404))

    serverStart()

  elif defined(EXAMPLE3):
    import std/strformat
    import std/re

    type
      PendingData = object
        url: string

    config:
      sslLib = BearSSL
      debugLog = true

      httpHeader:
        HeaderHost: "Host"
        HeaderAcceptEncoding: "Accept-Encoding"
        HeaderConnection: "Connection"

    var reqs: Pendings[PendingData]
    reqs.newPending(limit = 100)

    const IndexHtml = staticHtmlDocument:
      buildHtml(html):
        head:
          meta(charset="utf-8")
        body:
          text "welcome"

    const TestHtml = staticHtmlDocument:
      buildHtml(html):
        head:
          meta(charset="utf-8")
        body:
          text "[worker] {urlText}"

    const WsTestJs = staticScript:
      import jsffi
      import caprese/jslib

      var testDataBase = ""
      var testData = ""
      for i in 0..<100:
        testDataBase = testDataBase & "[testdata]"
      for i in 0..<100:
        testData = testData & testDataBase

      proc wsUrl(domain, path: cstring): cstring =
        var prot = if window.location.protocol == "https:".toJs: "wss:".cstring else: "ws:".cstring
        var port = window.location.port
        var sport = if port == 80.toJs or port == 443.toJs: "".cstring else: ":".cstring & port.to(cstring)
        result = prot & "//".cstring & domain & sport & "/".cstring & path

      var ws = newWebSocket(wsUrl("localhost", "ws"), "caprese-0.1".cstring)
      proc testSend() =
        if ws.readyState == WebSocket.OPEN:
          ws.send(testData)
      setInterval(testSend, 3000)

    const WsTestMinJs = scriptMinifier(code = WsTestJs, extern = "")

    const WsTestHtml = staticHtmlDocument:
      buildHtml(html):
        head:
          meta(charset="utf-8")
        body:
          text "websocket test"
          script: verbatim WsTestMinJs

    worker(num = 2):
      reqs.recvLoop(req):
        let urlText = sanitizeHtml(req.data.url)
        let clientId = req.cid
        clientId.send(fmt(TestHtml).addHeader())

    server(ssl = true, ip = "0.0.0.0", port = 8009):
      routes(host = "localhost"):
        certificates(path = "./certs/site_a"):
          privKey: "privkey.pem"
          fullChain: "fullchain.pem"

        # client: Client
        # url: string
        # headers: Headers

        get "/":
          send(IndexHtml.addHeader())

        get "/home", "/main", "/about":
          send(IndexHtml.addHeader())

        get re"/([a-z]+)(\d+)":
          send(sanitizeHtml(matches[0] & "|" & matches[1]).addHeader())

        get "/test":
          reqs.pending(PendingData(url: reqUrl))

        get "/wstest":
          send(WsTestHtml.addHeader())

        when defined(USE_STARTSWITH):
          get startsWith("/user/"):
            send(reqUrl[6..^1].addHeader(mimetype = "text"))
        else:
          get "/user/:username":
            send(sanitizeHtml(username).addHeader(mimetype = "text"))

        stream(path = "/ws", protocol = "caprese-0.1"):
          # client: Client
          onOpen:
            echo "onOpen"

          # client: Client
          # opcode: WebSocketOpCode
          # data: ptr UncheckedArray[byte]
          # size: int
          # content: string
          onMessage:
            echo "onMessage"
            wsSend(content, WebSocketOpcode.Binary)

          onClose:
            echo "onClose"

        stream(path = "/ws2", protocol = "caprese-0.1"):
          # client: Client
          onOpen:
            echo "onOpen"

          # client: Client
          # opcode: WebSocketOpCode
          # data: ptr UncheckedArray[byte]
          # size: int
          # content: string
          echo "stream test"
          case opcode
          of WebSocketOpcode.Binary, WebSocketOpcode.Text, WebSocketOpcode.Continue:
            echo "onMessage"
            wsSend(content, WebSocketOpcode.Binary)
          of WebSocketOpcode.Ping:
            wsSend(content, WebSocketOpcode.Pong)
          of WebSocketOpcode.Pong:
            debug "pong ", content
            SendResult.Success
          else: # WebSocketOpcode.Close
            echo "onClose"
            SendResult.None

        let urlText = sanitizeHtml(reqUrl)
        send(fmt"Not Found: {urlText}".addDocType().addHeader(Status404))

    server(ip = "0.0.0.0", port = 8089):
      routes(host = "localhost"):
        get "/":
          send(IndexHtml.addHeader())

        let urlText = sanitizeHtml(reqUrl)
        send(fmt"Not Found: {urlText}".addDocType().addHeader(Status404))

    serverStart()

  elif defined(BENCHMARK1):
    config:
      sslLib = None
      headerServer = true
      headerDate = true
      activeHeader = true
      connectionPreferred = InternalConnection
      urlRootSafe = false

    server(ip = "0.0.0.0", port = 8089):
      routes:
        get "/": "Hello, World!".addHeader("text").send
        "Not Found".addHeader(Status404, "text").send

    serverStart()

  elif defined(BENCHMARK2):
    config:
      sslLib = None
      headerServer = true
      headerDate = true
      activeHeader = true
      connectionPreferred = ExternalConnection
      urlRootSafe = false

    server(ip = "0.0.0.0", port = 8089):
      routes:
        get "/": "Hello, World!".addHeader("text").send
        "Not Found".addHeader(Status404, "text").send

    serverStart()

  else:
    if paramCount() != 1:
      echo "usage: caprese <public folder>"
      quit(QuitFailure)

    var publicPath = paramStr(1)
    initDynamicFile(publicPath)

    macro envSslFlag(): untyped =
      if os.getEnv("NOSSL") == "1":
        newLit(false)
      else:
        newLit(true)

    const sslFlag = envSslFlag()

    when not sslFlag:
      config:
        sslLib = None

    server(ssl = sslFlag, ip = "127.0.0.1", port = (when sslFlag: 8009 else: 8089)):
      routes:
        var fileContentResult = getDynamicFile(reqUrl())
        if fileContentResult.err == FileContentSuccess:
          var fileContent = fileContentResult.data
          return send(fileContent.content.addHeader(EncodingType.None, fileContent.md5, Status200, fileContent.mime))
        return send("Not Found".addHeader(Status404))

    serverStart()
