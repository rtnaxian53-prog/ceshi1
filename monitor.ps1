param(
    [switch]$Once,
    [string]$ConfigPath = (Join-Path $PSScriptRoot "config.json")
)

$ErrorActionPreference = "Stop"
[System.Net.ServicePointManager]::SecurityProtocol = [System.Net.SecurityProtocolType]::Tls12

$DataDir = Join-Path $PSScriptRoot "data"
if (-not (Test-Path $DataDir)) { New-Item -ItemType Directory -Path $DataDir -Force | Out-Null }

$ApiKeysPath   = Join-Path $DataDir "api_keys.json"
$TokenCfgPath  = Join-Path $DataDir "token_pricing.json"
$WidgetPosPath = Join-Path $DataDir "widget_pos.json"
$LogFilePath   = Join-Path $DataDir "disconnect_logs.jsonl"
$DashboardPath = Join-Path $PSScriptRoot "dashboard.html"

function Classify-NetError([string]$ErrMsg, [string]$ProxyUri) {
    $m = if ($ErrMsg) { $ErrMsg } else { "" }
    # Check if local proxy port itself is unreachable
    if ($ProxyUri -match 'http://([^:]+):(\d+)') {
        $pHost = $Matches[1]; $pPort = [int]$Matches[2]
        $tcp = $null; $pAlive = $false
        try {
            $tcp = New-Object System.Net.Sockets.TcpClient
            $iar = $tcp.BeginConnect($pHost, $pPort, $null, $null)
            if ($iar.AsyncWaitHandle.WaitOne(250, $false) -and $tcp.Connected) { $tcp.EndConnect($iar); $pAlive = $true }
        } catch {} finally { if ($tcp) { $tcp.Dispose() } }
        if (-not $pAlive) {
            return @{ code = "PROXY_DOWN"; reason = "本地代理端口 ($pHost`:$pPort) 无响应"; explain = "本地代理软件（如 Clash）可能已关闭、崩溃或端口被修改，请检查代理软件是否正在运行。" }
        }
    }
    if ($m -match 'sorry|风控|非 204') {
        return @{ code = "GOOGLE_BLOCKED"; reason = "Google 拦截/风控验证或异常跳转"; explain = "Google 未返回正常的 204 状态码，可能是当前出口 IP 触发了 Google 人机验证（/sorry）或流量被劫持。" }
    }
    if ($m -match 'HTTP\s*(\d{3})' -or $m -match '\((\d{3})\)') {
        $hc = $Matches[1]
        $exp = switch ($hc) {
            "403" { "目标服务器拒绝访问（403），可能是当前出口 IP 被目标站点风控拦截。" }
            "407" { "本地代理需要账号密码认证（407），请检查代理客户端认证设置。" }
            "429" { "请求过于频繁被限流（429），建议适当调大检测间隔或更换节点。" }
            "500" { "代理上游或目标服务器内部错误（500）。" }
            "502" { "网关错误（502 Bad Gateway），代理节点到目标网站之间链路异常。" }
            "503" { "服务暂时不可用（503），代理节点可能过载或正在重启。" }
            "504" { "网关超时（504 Gateway Timeout），代理节点转发请求超时。" }
            default { "目标服务器返回异常状态码 HTTP $hc。" }
        }
        return @{ code = "HTTP_$hc"; reason = "HTTP $hc 异常响应"; explain = $exp }
    }
    if ($m -match '超时|timed?\s*out|Timeout') {
        return @{ code = "TIMEOUT"; reason = "代理节点请求超时"; explain = "请求在设定时间内未收到回复，通常是当前代理节点拥堵、高丢包、线路断流或本机断网。" }
    }
    if ($m -match 'SSL|TLS|安全通道|trust|certificate|handshake') {
        return @{ code = "TLS_ERROR"; reason = "SSL/TLS 加密握手失败"; explain = "HTTPS 握手中断，常见于节点被干扰阻断、代理协议异常或系统时间不准确。" }
    }
    if ($m -match '解析|resolve|NameResolutionFailure|DNS') {
        return @{ code = "DNS_ERROR"; reason = "DNS 域名解析失败"; explain = "无法解析目标域名，请检查本机网络连接或代理软件的 DNS 配置。" }
    }
    if ($m -match '重置|关闭|reset|closed|aborted|强制关闭') {
        return @{ code = "NET_RESET"; reason = "网络连接被中途重置"; explain = "TCP 连接被对端或中间网络强制断开，常见于切换节点、热点波动或防火墙干扰。" }
    }
    if ($m -match '无法连接|refused|unreachable|ConnectFailure') {
        return @{ code = "CONN_FAIL"; reason = "无法建立网络连接"; explain = "无法连接到代理端口或远程服务器，请检查本机 Wi-Fi/热点和代理客户端状态。" }
    }
    return @{ code = "NET_ERROR"; reason = "网络连通异常"; explain = "发生未分类网络错误，请查看右侧原始报错详情。" }
}

function Load-Logs {
    $list = New-Object System.Collections.ArrayList
    if (Test-Path $LogFilePath) {
        try {
            $lines = Get-Content -Path $LogFilePath -Tail 500 -Encoding UTF8 -ErrorAction SilentlyContinue
            foreach ($l in $lines) {
                if (-not [string]::IsNullOrWhiteSpace($l)) {
                    try { [void]$list.Add(($l | ConvertFrom-Json)) } catch {}
                }
            }
        } catch {}
    }
    return ,$list
}

function Load-Config {
    if (-not (Test-Path $ConfigPath)) { throw "Config not found: $ConfigPath" }
    return ((Get-Content -Path $ConfigPath -Raw -Encoding UTF8) | ConvertFrom-Json)
}

function Mask-Key([string]$k) {
    if ([string]::IsNullOrWhiteSpace($k)) { return "" }
    if ($k.Length -le 8) { return "****" }
    return $k.Substring(0, 4) + "****" + $k.Substring($k.Length - 4)
}

function Load-ApiEntries {
    $list = New-Object System.Collections.ArrayList
    if (Test-Path $ApiKeysPath) {
        try {
            $raw = Get-Content -Path $ApiKeysPath -Raw -Encoding UTF8
            if (-not [string]::IsNullOrWhiteSpace($raw)) {
                $p = $raw | ConvertFrom-Json
                if ($p -is [System.Array]) { foreach ($x in $p) { [void]$list.Add($x) } }
                elseif ($null -ne $p) { [void]$list.Add($p) }
            }
        } catch {}
    }
    return ,$list
}

function Save-ApiEntries($list) {
    $arr = @($list)
    $json = if ($arr.Count -eq 0) { "[]" } elseif ($arr.Count -eq 1) { "[" + ($arr[0] | ConvertTo-Json -Depth 4 -Compress) + "]" } else { ($arr | ConvertTo-Json -Depth 4 -Compress) }
    Set-Content -Path $ApiKeysPath -Value $json -Encoding UTF8
}

function Load-TokenPricing {
    if (Test-Path $TokenCfgPath) {
        try {
            $raw = Get-Content -Path $TokenCfgPath -Raw -Encoding UTF8
            if (-not [string]::IsNullOrWhiteSpace($raw)) { return ($raw | ConvertFrom-Json) }
        } catch {}
    }
    return [PSCustomObject]@{
        inputUsdPerM  = 2.0
        cacheUsdPerM  = 0.2
        outputUsdPerM = 12.0
        usdToCny      = 7.25
    }
}

function Resolve-ProxyUri($Config) {
    $h = if ($Config.proxyHost) { $Config.proxyHost } else { "127.0.0.1" }
    if ([int]$Config.proxyPort -gt 0) { return "http://${h}:$($Config.proxyPort)" }

    # 1. Follow Windows System Proxy first (matches real browser behavior!)
    try {
        $reg = Get-ItemProperty 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings' -ErrorAction SilentlyContinue
        if ($reg -and [int]$reg.ProxyEnable -eq 1 -and -not [string]::IsNullOrWhiteSpace($reg.ProxyServer)) {
            $ps = [string]$reg.ProxyServer
            if ($ps -match 'https?=([^;]+)') { $ps = $Matches[1] }
            elseif ($ps -match '^([^;=]+)$') { $ps = $Matches[1] }
            if ($ps -and $ps -notmatch '^https?://') { $ps = "http://$ps" }
            if ($ps) { return $ps }
        }
    } catch {}

    # 2. If System Proxy is OFF, check if a TUN adapter (Clash Meta / Mihomo / Sing-box) is active -> use direct (system routing)
    try {
        $tun = Get-NetAdapter -ErrorAction SilentlyContinue | Where-Object { $_.Status -eq 'Up' -and ($_.Name -match 'Meta|Clash|Mihomo|Sing|TUN|Wintun' -or $_.InterfaceDescription -match 'Wintun|Meta Tunnel|Clash') } | Select-Object -First 1
        if ($tun) { return "" }
    } catch {}

    # 3. Otherwise stay Direct so it matches browser (if browser can't reach Google, robot turns RED immediately!)
    return ""
}

$googleProbeBlock = {
    param($Url, $ProxyUri, $TimeoutMs)
    [System.Net.ServicePointManager]::SecurityProtocol = [System.Net.SecurityProtocolType]::Tls12
    $ok = $false; $ms = -1; $err = ""
    $resp = $null
    try {
        $sw = [System.Diagnostics.Stopwatch]::StartNew()
        $req = [System.Net.HttpWebRequest]::Create($Url)
        $req.Method = "GET"
        $req.Timeout = [int]$TimeoutMs
        $req.ReadWriteTimeout = [int]$TimeoutMs
        $req.AllowAutoRedirect = $false
        $req.KeepAlive = $false
        $req.UserAgent = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36"
        if ($ProxyUri) {
            $req.Proxy = New-Object System.Net.WebProxy($ProxyUri)
        } else {
            # Explicitly bypass stale proxies when System Proxy is OFF
            $req.Proxy = [System.Net.GlobalProxySelection]::GetEmptyWebProxy()
        }
        $resp = $req.GetResponse()
        $sw.Stop()
        $code = [int]$resp.StatusCode
        $expect204 = ($Url -match 'generate_204')
        if ($expect204) {
            if ($code -eq 204) {
                $ok = $true; $ms = [int]$sw.ElapsedMilliseconds
            } else {
                $loc = [string]$resp.Headers["Location"]
                $err = if ($loc -match 'sorry') { "HTTP $code (Google 触发风控验证 /sorry)" } else { "HTTP $code (非 204 响应，可能被劫持或拦截 $loc)" }
            }
        } elseif ($code -ge 200 -and $code -lt 300) {
            $ok = $true; $ms = [int]$sw.ElapsedMilliseconds
        } else {
            $err = "HTTP $code"
        }
    } catch {
        $err = $_.Exception.Message
    } finally { if ($resp) { $resp.Dispose() } }
    return [PSCustomObject]@{ ts = (Get-Date).ToString("HH:mm:ss"); ok = $ok; ms = $ms; err = $err }
}

$ipPurityBlock = {
    param($ProxyUri)
    [System.Net.ServicePointManager]::SecurityProtocol = [System.Net.SecurityProtocolType]::Tls12
    $info = [PSCustomObject]@{
        ok            = $false
        ip            = ""
        country       = ""
        countryCode   = ""
        region        = ""
        city          = ""
        district      = ""
        town          = ""
        road          = ""
        zip           = ""
        lat           = $null
        lon           = $null
        timezone      = ""
        rdns          = ""
        fullLocation  = ""
        detailAddress = ""
        isp           = ""
        org           = ""
        asn           = ""
        ipType        = "未知"
        isNative      = $null
        humanPct      = $null
        isProxy       = $false
        isHosting     = $false
        isMobile      = $false
        riskScore     = -1
        riskSource    = "ip.xbuding.com"
        purityLabel   = "检测中"
        purityLevel   = "info"
        checkedAt     = (Get-Date).ToString("yyyy-MM-dd HH:mm:ss")
        error         = ""
    }

    function Fetch-Json($u, $pUri) {
        $r = $null
        try {
            $req = [System.Net.HttpWebRequest]::Create($u)
            $req.Method = "GET"; $req.Timeout = 9000; $req.UserAgent = "NetApiMonitor/1.0"
            if ($pUri) { $req.Proxy = New-Object System.Net.WebProxy($pUri) }
            $r = $req.GetResponse()
            $sr = New-Object System.IO.StreamReader($r.GetResponseStream(), [System.Text.Encoding]::UTF8)
            $txt = $sr.ReadToEnd(); $sr.Close()
            return ($txt | ConvertFrom-Json)
        } finally { if ($r) { $r.Dispose() } }
    }

    # Step 1: Fast exit IP + Chinese district/town & coordinates from ip-api.com (with ipify fallback)
    try {
        $d1 = Fetch-Json "http://ip-api.com/json/?fields=status,country,countryCode,regionName,city,district,zip,lat,lon,timezone,isp,org,as,mobile,proxy,hosting,query&lang=zh-CN" $ProxyUri
        if ($d1 -and $d1.status -eq "success") {
            $info.ok          = $true
            $info.ip          = [string]$d1.query
            $info.country     = [string]$d1.country
            $info.countryCode = [string]$d1.countryCode
            $info.region      = [string]$d1.regionName
            $info.city        = [string]$d1.city
            $info.district    = [string]$d1.district
            $info.zip         = [string]$d1.zip
            if ($null -ne $d1.lat) { $info.lat = [Math]::Round([double]$d1.lat, 5) }
            if ($null -ne $d1.lon) { $info.lon = [Math]::Round([double]$d1.lon, 5) }
            if ($d1.timezone) { $info.timezone = [string]$d1.timezone }
            $info.isp         = [string]$d1.isp
            $info.org         = [string]$d1.org
            $info.asn         = [string]$d1.as
            $info.isProxy     = [bool]$d1.proxy
            $info.isHosting   = [bool]$d1.hosting
            $info.isMobile    = [bool]$d1.mobile
        }
    } catch {
        $info.error = $_.Exception.Message
    }

    if (-not $info.ok) {
        try {
            $ipf = Fetch-Json "https://api.ipify.org?format=json" $ProxyUri
            if ($ipf -and $ipf.ip) { $info.ok = $true; $info.ip = [string]$ipf.ip; $info.error = "" }
        } catch {}
    }

    # Step 2: Primary multi-source purity report from ip.xbuding.com
    if ($info.ok -and $info.ip) {
        $xbOk = $false
        try {
            $xb = Fetch-Json "https://ip.xbuding.com/api/ip/$($info.ip)" $ProxyUri
            if ($xb -and $xb.ok -and $xb.report) {
                $rep = $xb.report
                $xbOk = $true
                if ($null -ne $rep.riskScore) { $info.riskScore = [int]$rep.riskScore }
                if ($null -ne $rep.isNative)  { $info.isNative  = [bool]$rep.isNative }
                if ($rep.botRatio -and $null -ne $rep.botRatio.humanPct) {
                    $info.humanPct = [Math]::Round([double]$rep.botRatio.humanPct, 1)
                }
                if ($rep.asnType) { $info.ipType = [string]$rep.asnType }
                elseif ($rep.ipType) { $info.ipType = [string]$rep.ipType }
                if ([string]::IsNullOrWhiteSpace($info.country) -and $rep.countryName) { $info.country = [string]$rep.countryName }
                if ([string]::IsNullOrWhiteSpace($info.region) -and $rep.region)       { $info.region  = [string]$rep.region }
                if ([string]::IsNullOrWhiteSpace($info.city) -and $rep.city)           { $info.city    = [string]$rep.city }
                if ($null -ne $rep.lat) { $info.lat = [Math]::Round([double]$rep.lat, 5) }
                if ($null -ne $rep.lon) { $info.lon = [Math]::Round([double]$rep.lon, 5) }
                if ($rep.timezone) { $info.timezone = [string]$rep.timezone }
                if ($rep.rdns)     { $info.rdns     = [string]$rep.rdns }
                if ($rep.isp) { $info.isp = [string]$rep.isp }
                if ($rep.asn) { $info.asn = [string]$rep.asn }
                if ($rep.flags) {
                    if ($rep.flags.proxy -or $rep.flags.vpn -or $rep.flags.tor) { $info.isProxy = $true }
                    if ($rep.flags.hosting -or $rep.flags.datacenter) { $info.isHosting = $true }
                }
                # Extract finer district/city from proxycheck geoSource if ip-api district was empty
                if ([string]::IsNullOrWhiteSpace($info.district) -and $rep.geoSources) {
                    $pc = $rep.geoSources | Where-Object { $_.source -eq "proxycheck" } | Select-Object -First 1
                    if ($pc -and $pc.location) {
                        $segs = ($pc.location -split ',') | ForEach-Object { $_.Trim() } | Where-Object { $_ }
                        if ($segs.Count -ge 3) { $info.district = $segs[$segs.Count - 1] }
                    }
                }
                $rl = [string]$rep.riskLevel
                if ($rl -eq "high" -or $info.riskScore -ge 66) {
                    $info.purityLabel = "高风险 (xbuding)"
                    $info.purityLevel = "err"
                } elseif ($rl -eq "medium" -or $info.riskScore -ge 35) {
                    $info.purityLabel = "中等风险 (xbuding)"
                    $info.purityLevel = "warn"
                } else {
                    $info.purityLabel = if ($info.isNative) { "高纯净 · 原生 IP" } else { "低风险 · 较干净" }
                    $info.purityLevel = "ok"
                }
            }
        } catch {}

        # Step 3: Reverse-geocode (lat, lon) via OSM Nominatim for town/street/postcode detail
        if ($null -ne $info.lat -and $null -ne $info.lon) {
            try {
                $nomUrl = "https://nominatim.openstreetmap.org/reverse?format=jsonv2&lat=$($info.lat)&lon=$($info.lon)&accept-language=zh-CN&zoom=16"
                $nom = Fetch-Json $nomUrl $ProxyUri
                if ($nom -and $nom.address) {
                    $ad = $nom.address
                    $dParts = New-Object System.Collections.Generic.List[string]
                    foreach ($seg in @($ad.country, $ad.state, $ad.province, $ad.county, $ad.city, $ad.city_district, $ad.suburb, $ad.town, $ad.village, $ad.quarter, $ad.neighbourhood, $ad.road)) {
                        $s = [string]$seg
                        if (-not [string]::IsNullOrWhiteSpace($s)) {
                            $clean = ($s -split '/')[0].Trim()
                            if ($clean -and -not $dParts.Contains($clean)) { $dParts.Add($clean) }
                        }
                    }
                    if ($dParts.Count -gt 0) { $info.detailAddress = ($dParts -join " · ") }
                    if ($ad.postcode -and [string]::IsNullOrWhiteSpace($info.zip)) { $info.zip = [string]$ad.postcode }
                    if ($ad.town) { $info.town = [string]$ad.town }
                    elseif ($ad.suburb) { $info.town = [string]$ad.suburb }
                    elseif ($ad.quarter) { $info.town = [string]$ad.quarter }
                    if ($ad.road) { $info.road = [string]$ad.road }
                }
            } catch {}
        }

        # Build detailed location string
        $parts = New-Object System.Collections.Generic.List[string]
        foreach ($seg in @($info.country, $info.region, $info.city, $info.district, $info.town)) {
            if (-not [string]::IsNullOrWhiteSpace($seg) -and -not $parts.Contains($seg)) { $parts.Add($seg) }
        }
        $info.fullLocation = ($parts -join " · ")
        if ([string]::IsNullOrWhiteSpace($info.detailAddress)) { $info.detailAddress = $info.fullLocation }

        if (-not $xbOk) {
            $info.riskSource = "ip-api.com (备用)"
            $info.ipType = if ($info.isMobile) { "移动网络" } elseif ($info.isHosting) { "机房 (Hosting)" } else { "住宅 (Residential)" }
            if ($info.isProxy) { $info.purityLabel = "高风险 / 代理标记"; $info.purityLevel = "err" }
            elseif ($info.isHosting) { $info.purityLabel = "较干净（云机房）"; $info.purityLevel = "ok" }
            else { $info.purityLabel = "高纯净（住宅 IP）"; $info.purityLevel = "ok" }
        }
    }
    return $info
}

$tokenScanBlock = {
    param($Pricing)
    $brainDir = Join-Path $env:USERPROFILE ".gemini\antigravity\brain"
    $now = Get-Date
    $todayStart = $now.Date
    $monthStart = Get-Date -Year $now.Year -Month $now.Month -Day 1 -Hour 0 -Minute 0 -Second 0
    $yearStart  = Get-Date -Year $now.Year -Month 1 -Day 1 -Hour 0 -Minute 0 -Second 0

    $todayConvs = 0; $totalConvs = 0
    $todayUserMsgs = 0; $todayCalls = 0; $todayIn = 0L; $todayCache = 0L; $todayOut = 0L
    $monthUserMsgs = 0; $monthCalls = 0; $monthIn = 0L; $monthCache = 0L; $monthOut = 0L
    $yearUserMsgs  = 0; $yearCalls  = 0; $yearIn  = 0L; $yearCache  = 0L; $yearOut  = 0L
    $totalUserMsgs = 0; $totalCalls = 0; $totalIn = 0L; $totalCache = 0L; $totalOut = 0L

    if (Test-Path $brainDir) {
        $dirs = Get-ChildItem -Path $brainDir -Directory -ErrorAction SilentlyContinue
        $totalConvs = @($dirs).Count
        $logs = Get-ChildItem -Path $brainDir -Filter "transcript.jsonl" -Recurse -Depth 3 -ErrorAction SilentlyContinue
        foreach ($lf in $logs) {
            $hitToday = $false
            try {
                $lines = Get-Content -Path $lf.FullName -Encoding UTF8 -ErrorAction SilentlyContinue
                foreach ($line in $lines) {
                    if ($line -notmatch 'USER_INPUT|input_tokens|output_tokens') { continue }
                    try {
                        $o = $line | ConvertFrom-Json
                        $isToday = $false; $isMonth = $false; $isYear = $false
                        if ($o.created_at) {
                            $dt = [DateTime]::Parse($o.created_at).ToLocalTime()
                            if ($dt -ge $yearStart)  { $isYear = $true }
                            if ($dt -ge $monthStart) { $isMonth = $true }
                            if ($dt -ge $todayStart) { $isToday = $true; $hitToday = $true }
                        }
                        if ($o.type -eq "USER_INPUT") {
                            $totalUserMsgs++
                            if ($isYear)  { $yearUserMsgs++ }
                            if ($isMonth) { $monthUserMsgs++ }
                            if ($isToday) { $todayUserMsgs++ }
                        }
                        if ($o.input_tokens -or $o.output_tokens) {
                            $inT = [long]$o.input_tokens; $caT = [long]$o.cache_read_tokens; $ouT = [long]$o.output_tokens
                            $totalCalls++; $totalIn += $inT; $totalCache += $caT; $totalOut += $ouT
                            if ($isYear)  { $yearCalls++;  $yearIn  += $inT; $yearCache  += $caT; $yearOut  += $ouT }
                            if ($isMonth) { $monthCalls++; $monthIn += $inT; $monthCache += $caT; $monthOut += $ouT }
                            if ($isToday) { $todayCalls++; $todayIn += $inT; $todayCache += $caT; $todayOut += $ouT }
                        }
                    } catch {}
                }
            } catch {}
            if ($hitToday) { $todayConvs++ }
        }
    }

    $inRate = if ($Pricing -and $Pricing.inputUsdPerM) { [double]$Pricing.inputUsdPerM } else { 2.0 }
    $caRate = if ($Pricing -and $Pricing.cacheUsdPerM) { [double]$Pricing.cacheUsdPerM } else { 0.2 }
    $ouRate = if ($Pricing -and $Pricing.outputUsdPerM) { [double]$Pricing.outputUsdPerM } else { 12.0 }
    $fx     = if ($Pricing -and $Pricing.usdToCny) { [double]$Pricing.usdToCny } else { 7.25 }

    function Calc-Cny($inV, $caV, $ouV) {
        $unc = [Math]::Max(0L, $inV - $caV)
        return [Math]::Round((($unc / 1000000.0) * $inRate + ($caV / 1000000.0) * $caRate + ($ouV / 1000000.0) * $ouRate) * $fx, 2)
    }

    return [PSCustomObject]@{
        available     = (Test-Path $brainDir)
        todayConvs    = $todayConvs
        totalConvs    = $totalConvs
        todayUserMsgs = $todayUserMsgs
        todayCalls    = $todayCalls
        todayInTok    = $todayIn
        todayCacheTok = $todayCache
        todayOutTok   = $todayOut
        todayTotalTok = ($todayIn + $todayOut)
        todayCny      = (Calc-Cny $todayIn $todayCache $todayOut)
        monthUserMsgs = $monthUserMsgs
        monthTotalTok = ($monthIn + $monthOut)
        monthCny      = (Calc-Cny $monthIn $monthCache $monthOut)
        yearUserMsgs  = $yearUserMsgs
        yearTotalTok  = ($yearIn + $yearOut)
        yearCny       = (Calc-Cny $yearIn $yearCache $yearOut)
        totalUserMsgs = $totalUserMsgs
        totalTok      = ($totalIn + $totalOut)
        totalCny      = (Calc-Cny $totalIn $totalCache $totalOut)
        inputUsdPerM  = $inRate
        cacheUsdPerM  = $caRate
        outputUsdPerM = $ouRate
        usdToCny      = $fx
        updatedAt     = (Get-Date).ToString("HH:mm:ss")
    }
}

function Get-LiveAgentProgress {
    $brainDir = Join-Path $env:USERPROFILE ".gemini\antigravity\brain"
    if (-not (Test-Path $brainDir)) {
        return [PSCustomObject]@{ available = $false; state = "none"; runningCount = 0; label = ""; updatedAt = "" }
    }
    try {
        $now = Get-Date
        $cut = $now.AddMinutes(-60)
        $logs = Get-ChildItem -Path $brainDir -Filter "transcript.jsonl" -Recurse -Depth 3 -ErrorAction SilentlyContinue |
                Where-Object { $_.LastWriteTime -ge $cut } | Sort-Object LastWriteTime -Descending
        if (-not $logs -or @($logs).Count -eq 0) {
            return [PSCustomObject]@{ available = $true; state = "done"; runningCount = 0; label = "全部完成"; updatedAt = "" }
        }
        $runningCount = 0
        $latestTime = ""
        foreach ($lf in $logs) {
            if (-not $latestTime) { $latestTime = $lf.LastWriteTime.ToString("HH:mm:ss") }
            $ageSec = ($now - $lf.LastWriteTime).TotalSeconds
            $tail = Get-Content -Path $lf.FullName -Tail 3 -Encoding UTF8 -ErrorAction SilentlyContinue
            $lastObj = $null
            for ($i = @($tail).Count - 1; $i -ge 0; $i--) {
                if (-not [string]::IsNullOrWhiteSpace($tail[$i])) {
                    try { $lastObj = $tail[$i] | ConvertFrom-Json; break } catch {}
                }
            }
            if ($lastObj) {
                $isRun = $false
                if ($lastObj.status -eq "RUNNING" -and $ageSec -lt 1800) { $isRun = $true }
                elseif ($lastObj.type -in @("USER_INPUT", "GENERIC", "SYSTEM_MESSAGE") -and $ageSec -lt 600) { $isRun = $true }
                elseif ($lastObj.type -eq "PLANNER_RESPONSE" -and ($lastObj.status -ne "DONE" -or ($lastObj.tool_calls -and @($lastObj.tool_calls).Count -gt 0)) -and $ageSec -lt 1800) { $isRun = $true }
                if ($isRun) { $runningCount++ }
            }
        }
        return [PSCustomObject]@{
            available    = $true
            state        = if ($runningCount -gt 0) { "running" } else { "done" }
            runningCount = $runningCount
            label        = if ($runningCount -gt 0) { "${runningCount}个进行中" } else { "全部完成" }
            updatedAt    = $latestTime
        }
    } catch {
        return [PSCustomObject]@{ available = $false; state = "none"; runningCount = 0; label = ""; updatedAt = "" }
    }
}

$cfg = Load-Config

if ($Once) {
    $pUri = Resolve-ProxyUri $cfg
    $g = & $googleProbeBlock $cfg.googleTestUrl $pUri $cfg.timeoutMs
    $ip = & $ipPurityBlock $pUri
    Write-Host "Proxy: $(if($pUri){$pUri}else{'Direct'}) | Google: $(if($g.ok){"$($g.ms)ms"}else{'FAIL'}) | IP: $($ip.ip) ($($ip.fullLocation)) | Risk: $($ip.riskScore) ($($ip.purityLabel))"
    exit 0
}

$mutexName = "Global\NetApiMonitorShareableMutex"
$createdNew = $false
$mutex = New-Object System.Threading.Mutex($true, $mutexName, [ref]$createdNew)
if (-not $createdNew) {
    Start-Process "http://127.0.0.1:$($cfg.webPort)/"
    exit 0
}

Add-Type -AssemblyName System.Windows.Forms
Add-Type -AssemblyName System.Drawing

$shared = [hashtable]::Synchronized(@{
    Running           = $true
    ProxyUri          = (Resolve-ProxyUri $cfg)
    GoogleHistory     = (New-Object System.Collections.ArrayList)
    GoogleSummaryJson = '{"ok":false,"ms":-1,"avgMs":-1,"minMs":-1,"maxMs":-1,"jitterMs":0,"uptimePct":0,"lossPct":0,"history":[]}'
    IpPurityJson      = '{"ok":false,"purityLabel":"正在检测 IP 纯净度...","purityLevel":"info"}'
    ApiEntries        = (Load-ApiEntries)
    Logs              = (Load-Logs)
    TokenPricing      = (Load-TokenPricing)
    TokenStatsJson    = '{}'
    AgentProgressJson = '{"available":false,"state":"none","label":"","updatedAt":""}'
    TriggerIpRefresh  = $true
    TriggerApiRefresh = $true
    TriggerTokenScan  = $true
    ApiKeysPath       = $ApiKeysPath
    TokenCfgPath      = $TokenCfgPath
    LogFilePath       = $LogFilePath
})

function Add-DisconnectLog([string]$Level, [string]$Code, [string]$Reason, [string]$Explain, [string]$RawDetail) {
    $entry = [PSCustomObject]@{
        time    = (Get-Date).ToString("yyyy-MM-dd HH:mm:ss")
        level   = $Level
        code    = $Code
        reason  = $Reason
        explain = $Explain
        detail  = $RawDetail
    }
    [System.Threading.Monitor]::Enter($shared.SyncRoot)
    try {
        if ($null -eq $shared.Logs) { $shared.Logs = New-Object System.Collections.ArrayList }
        [void]$shared.Logs.Add($entry)
        while ($shared.Logs.Count -gt 500) { $shared.Logs.RemoveAt(0) }
    } finally { [System.Threading.Monitor]::Exit($shared.SyncRoot) }
    try { Add-Content -Path $LogFilePath -Value ($entry | ConvertTo-Json -Compress) -Encoding UTF8 } catch {}
}

# Embedded HTTP Server Runspace
$webPort = if ($cfg.webPort -gt 0) { [int]$cfg.webPort } else { 25776 }
$httpPs = [powershell]::Create()
[void]$httpPs.AddScript({
    param($Shared, $Port, $DashPath)
    function Mask-K($k) {
        if ([string]::IsNullOrWhiteSpace($k)) { return "" }
        if ($k.Length -le 8) { return "****" }
        return $k.Substring(0, 4) + "****" + $k.Substring($k.Length - 4)
    }
    function Save-Apis($list, $path) {
        $arr = @($list)
        $json = if ($arr.Count -eq 0) { "[]" } elseif ($arr.Count -eq 1) { "[" + ($arr[0] | ConvertTo-Json -Depth 4 -Compress) + "]" } else { ($arr | ConvertTo-Json -Depth 4 -Compress) }
        Set-Content -Path $path -Value $json -Encoding UTF8
    }

    $listener = New-Object System.Net.HttpListener
    $listener.Prefixes.Add("http://127.0.0.1:$Port/")
    try { $listener.Start() } catch { return }

    while ($Shared.Running -and $listener.IsListening) {
        $resp = $null
        try {
            $ctx = $listener.GetContext()
            $req = $ctx.Request
            $resp = $ctx.Response
            $path = $req.Url.AbsolutePath

            $contentType = "application/json; charset=utf-8"
            $body = ""

            if ($path -eq "/" -or $path -eq "/index.html") {
                $contentType = "text/html; charset=utf-8"
                $body = if (Test-Path $DashPath) { Get-Content -Path $DashPath -Raw -Encoding UTF8 } else { "<h1>dashboard.html not found</h1>" }
            }
            elseif ($path -eq "/api/network") {
                $body = "{`"proxy`":`"$($Shared.ProxyUri)`",`"google`":$($Shared.GoogleSummaryJson),`"ip`":$($Shared.IpPurityJson),`"progress`":$($Shared.AgentProgressJson)}"
            }
            elseif ($path -eq "/api/ip/refresh" -and $req.HttpMethod -eq "POST") {
                $Shared.TriggerIpRefresh = $true
                $body = '{"accepted":true}'
            }
            elseif ($path -eq "/api/tokens" -and $req.HttpMethod -eq "GET") {
                $body = $Shared.TokenStatsJson
            }
            elseif ($path -eq "/api/tokens" -and $req.HttpMethod -eq "POST") {
                $sr = New-Object System.IO.StreamReader($req.InputStream, [System.Text.Encoding]::UTF8)
                $inObj = ($sr.ReadToEnd()) | ConvertFrom-Json
                $sr.Close()
                $newP = [PSCustomObject]@{
                    inputUsdPerM  = if ($null -ne $inObj.inputUsdPerM) { [double]$inObj.inputUsdPerM } else { 2.0 }
                    cacheUsdPerM  = if ($null -ne $inObj.cacheUsdPerM) { [double]$inObj.cacheUsdPerM } else { 0.2 }
                    outputUsdPerM = if ($null -ne $inObj.outputUsdPerM) { [double]$inObj.outputUsdPerM } else { 12.0 }
                    usdToCny      = if ($null -ne $inObj.usdToCny -and [double]$inObj.usdToCny -gt 0) { [double]$inObj.usdToCny } else { 7.25 }
                }
                [System.Threading.Monitor]::Enter($Shared.SyncRoot)
                try {
                    $Shared.TokenPricing = $newP
                    Set-Content -Path $Shared.TokenCfgPath -Value ($newP | ConvertTo-Json -Compress) -Encoding UTF8
                } finally { [System.Threading.Monitor]::Exit($Shared.SyncRoot) }
                $Shared.TriggerTokenScan = $true
                $body = '{"ok":true}'
            }
            elseif ($path -eq "/api/apis" -and $req.HttpMethod -eq "GET") {
                $out = @()
                [System.Threading.Monitor]::Enter($Shared.SyncRoot)
                try {
                    if ($null -ne $Shared.ApiEntries) {
                        foreach ($a in $Shared.ApiEntries) {
                            $out += [PSCustomObject]@{
                                id          = $a.id
                                name        = $a.name
                                provider    = $a.provider
                                endpoint    = $a.endpoint
                                maskedKey   = (Mask-K $a.apiKey)
                                budget      = [double]$a.budget
                                currency    = $a.currency
                                useProxy    = [bool]$a.useProxy
                                lastBalance = if ($null -ne $a.lastBalance) { [double]$a.lastBalance } else { $null }
                                usedPct     = if ($null -ne $a.usedPct) { [double]$a.usedPct } else { 0 }
                                isAvailable = [bool]$a.isAvailable
                                lastChecked = $a.lastChecked
                                lastError   = $a.lastError
                            }
                        }
                    }
                } finally { [System.Threading.Monitor]::Exit($Shared.SyncRoot) }
                $body = if ($out.Count -eq 0) { "[]" } elseif ($out.Count -eq 1) { "[" + ($out[0] | ConvertTo-Json -Compress) + "]" } else { ($out | ConvertTo-Json -Compress) }
            }
            elseif ($path -eq "/api/apis" -and $req.HttpMethod -eq "POST") {
                $sr = New-Object System.IO.StreamReader($req.InputStream, [System.Text.Encoding]::UTF8)
                $inObj = ($sr.ReadToEnd()) | ConvertFrom-Json
                $sr.Close()
                [System.Threading.Monitor]::Enter($Shared.SyncRoot)
                try {
                    if ($null -eq $Shared.ApiEntries) { $Shared.ApiEntries = New-Object System.Collections.ArrayList }
                    $newItem = [PSCustomObject]@{
                        id          = [Guid]::NewGuid().ToString("N").Substring(0, 10)
                        name        = if ($inObj.name) { [string]$inObj.name } else { "API 账号" }
                        provider    = if ($inObj.provider) { [string]$inObj.provider } else { "deepseek" }
                        endpoint    = if ($inObj.endpoint) { [string]$inObj.endpoint } else { "https://api.deepseek.com/user/balance" }
                        apiKey      = [string]$inObj.apiKey
                        budget      = if ($null -ne $inObj.budget -and "$($inObj.budget)" -ne "") { [double]$inObj.budget } else { 0 }
                        currency    = if ($inObj.currency) { [string]$inObj.currency } else { "CNY" }
                        useProxy    = [bool]$inObj.useProxy
                        lastBalance = if ($null -ne $inObj.lastBalance -and "$($inObj.lastBalance)" -ne "") { [double]$inObj.lastBalance } else { $null }
                        usedPct     = 0
                        isAvailable = $true
                        lastChecked = ""
                        lastError   = ""
                    }
                    [void]$Shared.ApiEntries.Add($newItem)
                    Save-Apis $Shared.ApiEntries $Shared.ApiKeysPath
                } finally { [System.Threading.Monitor]::Exit($Shared.SyncRoot) }
                $Shared.TriggerApiRefresh = $true
                $body = '{"ok":true}'
            }
            elseif ($path -eq "/api/apis/balance" -and $req.HttpMethod -eq "POST") {
                $sr = New-Object System.IO.StreamReader($req.InputStream, [System.Text.Encoding]::UTF8)
                $inObj = ($sr.ReadToEnd()) | ConvertFrom-Json
                $sr.Close()
                [System.Threading.Monitor]::Enter($Shared.SyncRoot)
                try {
                    foreach ($a in $Shared.ApiEntries) {
                        if ($a.id -eq $inObj.id) {
                            $a.lastBalance = [double]$inObj.lastBalance
                            $b = [double]$a.budget
                            $a.usedPct = if ($b -gt 0) { [Math]::Min(100, [Math]::Max(0, [Math]::Round((($b - $a.lastBalance) / $b) * 100, 1))) } else { 0 }
                            break
                        }
                    }
                    Save-Apis $Shared.ApiEntries $Shared.ApiKeysPath
                } finally { [System.Threading.Monitor]::Exit($Shared.SyncRoot) }
                $body = '{"ok":true}'
            }
            elseif ($path -eq "/api/apis" -and $req.HttpMethod -eq "DELETE") {
                $delId = $req.QueryString["id"]
                [System.Threading.Monitor]::Enter($Shared.SyncRoot)
                try {
                    for ($i = $Shared.ApiEntries.Count - 1; $i -ge 0; $i--) {
                        if ($Shared.ApiEntries[$i].id -eq $delId) { $Shared.ApiEntries.RemoveAt($i) }
                    }
                    Save-Apis $Shared.ApiEntries $Shared.ApiKeysPath
                } finally { [System.Threading.Monitor]::Exit($Shared.SyncRoot) }
                $body = '{"ok":true}'
            }
            elseif ($path -eq "/api/logs" -and $req.HttpMethod -eq "GET") {
                $lvl = $req.QueryString["level"]
                $q   = $req.QueryString["q"]
                $out = @()
                [System.Threading.Monitor]::Enter($Shared.SyncRoot)
                try {
                    if ($null -ne $Shared.Logs) {
                        for ($i = $Shared.Logs.Count - 1; $i -ge 0; $i--) {
                            $item = $Shared.Logs[$i]
                            if ($lvl -and $lvl -ne "ALL" -and $item.level -ne $lvl) { continue }
                            if ($q) {
                                $hay = "$($item.time) $($item.code) $($item.reason) $($item.explain) $($item.detail)"
                                if ($hay -notlike "*$q*") { continue }
                            }
                            $out += $item
                            if ($out.Count -ge 200) { break }
                        }
                    }
                } finally { [System.Threading.Monitor]::Exit($Shared.SyncRoot) }
                $body = if ($out.Count -eq 0) { "[]" } elseif ($out.Count -eq 1) { "[" + ($out[0] | ConvertTo-Json -Compress) + "]" } else { ($out | ConvertTo-Json -Compress) }
            }
            elseif ($path -eq "/api/logs/clear" -and $req.HttpMethod -eq "POST") {
                [System.Threading.Monitor]::Enter($Shared.SyncRoot)
                try {
                    if ($null -ne $Shared.Logs) { $Shared.Logs.Clear() }
                    Set-Content -Path $Shared.LogFilePath -Value "" -Encoding UTF8
                } finally { [System.Threading.Monitor]::Exit($Shared.SyncRoot) }
                $body = '{"ok":true}'
            }
            elseif ($path -eq "/api/logs/export" -and $req.HttpMethod -eq "GET") {
                $contentType = "text/csv; charset=utf-8"
                $resp.AddHeader("Content-Disposition", "attachment; filename=disconnect-logs.csv")
                $sb = New-Object System.Text.StringBuilder
                [void]$sb.AppendLine("时间,级别,错误代码,原因,说明,原始详情")
                [System.Threading.Monitor]::Enter($Shared.SyncRoot)
                try {
                    if ($null -ne $Shared.Logs) {
                        for ($i = $Shared.Logs.Count - 1; $i -ge 0; $i--) {
                            $l = $Shared.Logs[$i]
                            $esc = { param($s) '"' + (([string]$s) -replace '"', '""') + '"' }
                            [void]$sb.AppendLine("$(& $esc $l.time),$(& $esc $l.level),$(& $esc $l.code),$(& $esc $l.reason),$(& $esc $l.explain),$(& $esc $l.detail)")
                        }
                    }
                } finally { [System.Threading.Monitor]::Exit($Shared.SyncRoot) }
                $body = $sb.ToString()
            }
            elseif ($path -eq "/api/apis/refresh" -and $req.HttpMethod -eq "POST") {
                $Shared.TriggerApiRefresh = $true
                $body = '{"accepted":true}'
            }
            else {
                $resp.StatusCode = 404
                $body = '{"error":"not found"}'
            }

            $bytes = [System.Text.Encoding]::UTF8.GetBytes($body)
            $resp.ContentType = $contentType
            $resp.ContentLength64 = $bytes.Length
            $resp.OutputStream.Write($bytes, 0, $bytes.Length)
            $resp.OutputStream.Close()
        } catch {
            if (-not $Shared.Running) { break }
            try {
                if ($resp) {
                    $eb = [System.Text.Encoding]::UTF8.GetBytes((@{ error = $_.Exception.Message } | ConvertTo-Json -Compress))
                    $resp.StatusCode = 500; $resp.ContentType = "application/json; charset=utf-8"; $resp.ContentLength64 = $eb.Length
                    $resp.OutputStream.Write($eb, 0, $eb.Length); $resp.OutputStream.Close()
                }
            } catch {}
        }
    }
    try { $listener.Stop(); $listener.Close() } catch {}
}).AddArgument($shared).AddArgument($webPort).AddArgument($DashboardPath)
$httpHandle = $httpPs.BeginInvoke()

# ===== Floating Desktop Widget + 8s Smooth-Fade Android Bugdroid Peek =====
$baseWidgetOpacity = if ($cfg.widget -and $cfg.widget.opacity -gt 0.3) { [double]$cfg.widget.opacity } else { 0.92 }
$widgetPos = @{ x = -1; y = -1; topMost = $(if ($cfg.widget -and $null -ne $cfg.widget.topMost) { [bool]$cfg.widget.topMost } else { $true }) }
if (Test-Path $WidgetPosPath) {
    try {
        $wp = Get-Content -Path $WidgetPosPath -Raw -Encoding UTF8 | ConvertFrom-Json
        if ($null -ne $wp.x) { $widgetPos.x = [int]$wp.x }
        if ($null -ne $wp.y) { $widgetPos.y = [int]$wp.y }
        if ($null -ne $wp.topMost) { $widgetPos.topMost = [bool]$wp.topMost }
    } catch {}
}

$form = New-Object System.Windows.Forms.Form
$form.Text = "Net & API Monitor Widget"
$form.FormBorderStyle = [System.Windows.Forms.FormBorderStyle]::None
$form.ShowInTaskbar = $false
$form.TopMost = $widgetPos.topMost
$form.Size = New-Object System.Drawing.Size(304, 256)
$form.BackColor = [System.Drawing.Color]::FromArgb(15, 23, 42)
$form.Opacity = $baseWidgetOpacity
$form.StartPosition = [System.Windows.Forms.FormStartPosition]::Manual

$screen = [System.Windows.Forms.Screen]::PrimaryScreen.WorkingArea
if ($widgetPos.x -ge 0 -and $widgetPos.y -ge 0 -and $widgetPos.x -lt ($screen.Width - 60) -and $widgetPos.y -lt ($screen.Height - 60)) {
    $form.Location = New-Object System.Drawing.Point($widgetPos.x, $widgetPos.y)
} else {
    $form.Location = New-Object System.Drawing.Point(($screen.Right - $form.Width - 18), ($screen.Bottom - $form.Height - 18))
}

$form.Add_Paint({
    param($s, $e)
    $pen = New-Object System.Drawing.Pen([System.Drawing.Color]::FromArgb(51, 65, 85), 1)
    $e.Graphics.DrawRectangle($pen, 0, 0, $s.Width - 1, $s.Height - 1)
    $pen.Dispose()
})

$fontTitle = New-Object System.Drawing.Font("Microsoft YaHei UI", 9.5, [System.Drawing.FontStyle]::Bold)
$fontMain  = New-Object System.Drawing.Font("Microsoft YaHei UI", 8.5, [System.Drawing.FontStyle]::Regular)
$fontBold  = New-Object System.Drawing.Font("Microsoft YaHei UI", 8.5, [System.Drawing.FontStyle]::Bold)
$fontMono  = New-Object System.Drawing.Font("Consolas", 8.5, [System.Drawing.FontStyle]::Regular)
$clrText   = [System.Drawing.Color]::FromArgb(241, 245, 249)
$clrMuted  = [System.Drawing.Color]::FromArgb(148, 163, 184)
$clrOk     = [System.Drawing.Color]::FromArgb(34, 197, 94)
$clrWarn   = [System.Drawing.Color]::FromArgb(245, 158, 11)
$clrErr    = [System.Drawing.Color]::FromArgb(239, 68, 68)
$clrAccent = [System.Drawing.Color]::FromArgb(56, 189, 248)
$clrPurp   = [System.Drawing.Color]::FromArgb(167, 139, 250)

function New-WLabel($x, $y, $w, $h, $txt, $font, $color) {
    $l = New-Object System.Windows.Forms.Label
    $l.Location = New-Object System.Drawing.Point($x, $y)
    $l.Size = New-Object System.Drawing.Size($w, $h)
    $l.Text = $txt; $l.Font = $font; $l.ForeColor = $color
    $l.BackColor = [System.Drawing.Color]::Transparent
    return $l
}
function New-WBtn($x, $y, $w, $h, $txt) {
    $b = New-Object System.Windows.Forms.Button
    $b.Location = New-Object System.Drawing.Point($x, $y)
    $b.Size = New-Object System.Drawing.Size($w, $h)
    $b.Text = $txt
    $b.FlatStyle = [System.Windows.Forms.FlatStyle]::Flat
    $b.FlatAppearance.BorderSize = 0
    $b.BackColor = [System.Drawing.Color]::FromArgb(30, 41, 59)
    $b.ForeColor = $clrText
    $b.Font = New-Object System.Drawing.Font("Microsoft YaHei UI", 8)
    $b.Cursor = [System.Windows.Forms.Cursors]::Hand
    return $b
}

$wDot    = New-WLabel 12 10 16 20 "●" $fontTitle $clrOk
$wTitle  = New-WLabel 28 11 150 20 "网络与 API 监控" $fontTitle $clrText
$btnPin  = New-WBtn 190 8 34 22 $(if ($widgetPos.topMost) { "顶✓" } else { "顶" })
$btnWeb  = New-WBtn 228 8 42 22 "面板"
$btnMin  = New-WBtn 274 8 20 22 "×"

$wIp     = New-WLabel 12 36 280 18 "出口 IP: 检测中..." $fontMain $clrAccent
$wLoc    = New-WLabel 12 56 280 18 "地区: 检测中..." $fontMain $clrMuted
$wPurity = New-WLabel 12 76 280 18 "纯净度: 检测中..." $fontBold $clrOk

$div1 = New-Object System.Windows.Forms.Panel
$div1.Location = New-Object System.Drawing.Point(12, 100)
$div1.Size = New-Object System.Drawing.Size(280, 1)
$div1.BackColor = [System.Drawing.Color]::FromArgb(30, 41, 59)

$wGoogle = New-WLabel 12 108 280 18 "Google: 检测中..." $fontMono $clrText
$wJitter = New-WLabel 12 128 280 18 "波动: ±0ms   均值: -ms   稳: -%" $fontMain $clrMuted

$div2 = New-Object System.Windows.Forms.Panel
$div2.Location = New-Object System.Drawing.Point(12, 152)
$div2.Size = New-Object System.Drawing.Size(280, 1)
$div2.BackColor = [System.Drawing.Color]::FromArgb(30, 41, 59)

$wApi  = New-WLabel 12 160 280 20 "API: 点击「面板」添加 Key" $fontMain $clrPurp
$wTok  = New-WLabel 12 184 280 18 "日: - (¥0) | 月: - (¥0)" $fontBold $clrOk
$wTok2 = New-WLabel 12 204 280 18 "年: - (¥0) | 对话: 0/0次" $fontMain $clrMuted
$wProg = New-WLabel 12 226 280 20 "处理进度: 检测中..." $fontBold $clrAccent

$form.Controls.AddRange(@($wDot, $wTitle, $btnPin, $btnWeb, $btnMin, $wIp, $wLoc, $wPurity, $div1, $wGoogle, $wJitter, $div2, $wApi, $wTok, $wTok2, $wProg))

$dragState = @{ dragging = $false; offsetX = 0; offsetY = 0 }
$saveWidgetPos = {
    try { @{ x = $form.Location.X; y = $form.Location.Y; topMost = $form.TopMost } | ConvertTo-Json -Compress | Set-Content -Path $WidgetPosPath -Encoding UTF8 } catch {}
}
$onMouseDown = {
    param($s, $e)
    if ($e.Button -eq [System.Windows.Forms.MouseButtons]::Left) {
        $dragState.dragging = $true
        $pt = [System.Windows.Forms.Control]::MousePosition
        $dragState.offsetX = $pt.X - $form.Location.X
        $dragState.offsetY = $pt.Y - $form.Location.Y
    }
}
$onMouseMove = {
    if ($dragState.dragging) {
        $pt = [System.Windows.Forms.Control]::MousePosition
        $form.Location = New-Object System.Drawing.Point(($pt.X - $dragState.offsetX), ($pt.Y - $dragState.offsetY))
    }
}
$onMouseUp = {
    if ($dragState.dragging) { $dragState.dragging = $false; & $saveWidgetPos }
}
foreach ($ctrl in @($form, $wDot, $wTitle, $wIp, $wLoc, $wPurity, $wGoogle, $wJitter, $wApi, $wTok, $wTok2, $wProg)) {
    $ctrl.Add_MouseDown($onMouseDown); $ctrl.Add_MouseMove($onMouseMove); $ctrl.Add_MouseUp($onMouseUp)
}

# Android Bugdroid Sideways-Peeking Form (pure white eyes, belly-only pill badge, smooth fade & slide)
$peekForm = New-Object System.Windows.Forms.Form
$peekForm.Text = "Android Peek"
$peekForm.FormBorderStyle = [System.Windows.Forms.FormBorderStyle]::None
$peekForm.ShowInTaskbar = $false
$peekForm.TopMost = $widgetPos.topMost
$peekForm.Size = New-Object System.Drawing.Size(112, 118)
$peekKeyColor = [System.Drawing.Color]::FromArgb(1, 2, 3)
$peekForm.BackColor = $peekKeyColor
$peekForm.TransparencyKey = $peekKeyColor
$peekForm.Opacity = 0.0
$peekForm.StartPosition = [System.Windows.Forms.FormStartPosition]::Manual
$peekForm.Cursor = [System.Windows.Forms.Cursors]::Hand

# Enable WinForms DoubleBuffered on both forms to eliminate repaint flicker
$dbProp = [System.Windows.Forms.Control].GetProperty("DoubleBuffered", [System.Reflection.BindingFlags]::Instance -bor [System.Reflection.BindingFlags]::NonPublic)
if ($dbProp) {
    $dbProp.SetValue($form, $true, $null)
    $dbProp.SetValue($peekForm, $true, $null)
}

$peekState = @{
    Enabled       = $true
    IsPeeking     = $false
    Side          = "right"
    IdleSec       = 0
    StatusClr     = [System.Drawing.Color]::FromArgb(61, 220, 132)
    BadgeTxt      = "..."
    ProgAvailable = $false
    ProgState     = "done"
    ProgCount     = 0
    ProgDotTick   = 0
    LastRenderSig = ""
    AnimMode      = "none"
    AnimStep      = 0
    AnimTotal     = 12
    TargetX       = 0
    HiddenX       = 0
    PeekY         = 0
}

$peekForm.Add_Paint({
    param($s, $e)
    $bmp = New-Object System.Drawing.Bitmap($s.Width, $s.Height)
    $g = [System.Drawing.Graphics]::FromImage($bmp)
    try {
        $g.SmoothingMode = [System.Drawing.Drawing2D.SmoothingMode]::None
        $g.Clear($peekKeyColor)

        $bodyBrush  = New-Object System.Drawing.SolidBrush($peekState.StatusClr)
        $eyeBrush   = New-Object System.Drawing.SolidBrush([System.Drawing.Color]::White)
        $antPen     = New-Object System.Drawing.Pen($peekState.StatusClr, 4)
        $antPen.StartCap = [System.Drawing.Drawing2D.LineCap]::Round
        $antPen.EndCap   = [System.Drawing.Drawing2D.LineCap]::Round

        $saved = $g.Save()
        if ($peekState.Side -eq "right") {
            $g.TranslateTransform(76, 48); $g.RotateTransform(-74)
        } else {
            $g.TranslateTransform(36, 48); $g.RotateTransform(74)
        }

        $g.DrawLine($antPen, -14, -36, -23, -52)
        $g.DrawLine($antPen,  14, -36,  23, -52)
        $g.FillPie($bodyBrush, -28, -42, 56, 54, 180, 180)
        $g.FillEllipse($eyeBrush, -15, -31, 8, 8)
        $g.FillEllipse($eyeBrush,   7, -31, 8, 8)
        $g.FillRectangle($bodyBrush, -28, -11, 56, 46)
        $g.FillEllipse($bodyBrush, -39, -11, 10, 10); $g.FillRectangle($bodyBrush, -39, -6, 10, 22); $g.FillEllipse($bodyBrush, -39, 11, 10, 10)
        $g.FillEllipse($bodyBrush,  29, -11, 10, 10); $g.FillRectangle($bodyBrush,  29, -6, 10, 22); $g.FillEllipse($bodyBrush,  29, 11, 10, 10)
        $g.Restore($saved)

        $pillW = 44; $pillH = 18
        $pillX = if ($peekState.Side -eq "right") { 67 } else { 1 }
        $pillY = 41
        $pillBg   = New-Object System.Drawing.SolidBrush([System.Drawing.Color]::FromArgb(15, 23, 42))
        $pillPen  = New-Object System.Drawing.Pen([System.Drawing.Color]::FromArgb(241, 245, 249), 1)
        $txtBrush = New-Object System.Drawing.SolidBrush($peekState.StatusClr)
        $g.FillRectangle($pillBg, ($pillX + 4), $pillY, ($pillW - 8), $pillH)
        $g.FillEllipse($pillBg, $pillX, $pillY, 10, $pillH)
        $g.FillEllipse($pillBg, ($pillX + $pillW - 10), $pillY, 10, $pillH)
        $g.DrawRectangle($pillPen, ($pillX + 1), ($pillY + 1), ($pillW - 2), ($pillH - 2))

        $fnt = New-Object System.Drawing.Font("Consolas", 7.5, [System.Drawing.FontStyle]::Bold)
        $sf = New-Object System.Drawing.StringFormat
        $sf.Alignment = [System.Drawing.StringAlignment]::Center
        $sf.LineAlignment = [System.Drawing.StringAlignment]::Center
        $g.DrawString($peekState.BadgeTxt, $fnt, $txtBrush, (New-Object System.Drawing.RectangleF($pillX, $pillY, $pillW, $pillH)), $sf)

        if ($peekState.ProgAvailable) {
            $pW = 82; $pH = 19
            $pX = if ($peekState.Side -eq "right") { $s.Width - $pW - 2 } else { 2 }
            $pY = 95
            $isRun = ($peekState.ProgState -eq "running")
            $pClr = if ($isRun) { [System.Drawing.Color]::FromArgb(56, 189, 248) } else { [System.Drawing.Color]::FromArgb(34, 197, 94) }
            $dots = "." * (($peekState.ProgDotTick % 3) + 1)
            $pTxt = if ($isRun) { "● $($peekState.ProgCount)个进行中$dots" } else { "✓ 全部完成" }
            $pPen = New-Object System.Drawing.Pen($pClr, 1.2)
            $pTxtBrush = New-Object System.Drawing.SolidBrush($pClr)
            $pFnt = New-Object System.Drawing.Font("Microsoft YaHei UI", 7.5, [System.Drawing.FontStyle]::Bold)
            $g.FillRectangle($pillBg, ($pX + 4), $pY, ($pW - 8), $pH)
            $g.FillEllipse($pillBg, $pX, $pY, 10, $pH)
            $g.FillEllipse($pillBg, ($pX + $pW - 10), $pY, 10, $pH)
            $g.DrawRectangle($pPen, ($pX + 1), ($pY + 1), ($pW - 2), ($pH - 2))
            $g.DrawString($pTxt, $pFnt, $pTxtBrush, (New-Object System.Drawing.RectangleF($pX, $pY, $pW, $pH)), $sf)
            $pPen.Dispose(); $pTxtBrush.Dispose(); $pFnt.Dispose()
        }

        $sf.Dispose(); $fnt.Dispose(); $pillBg.Dispose(); $pillPen.Dispose(); $txtBrush.Dispose()
        $bodyBrush.Dispose(); $eyeBrush.Dispose(); $antPen.Dispose()
        $e.Graphics.DrawImageUnscaled($bmp, 0, 0)
    } finally {
        $g.Dispose()
        $bmp.Dispose()
    }
})

$requestPeekRedraw = {
    if (-not $peekState.IsPeeking) { return }
    $dotKey = if ($peekState.ProgState -eq "running") { ($peekState.ProgDotTick % 3) } else { 0 }
    $sig = "$($peekState.Side)|$($peekState.StatusClr.ToArgb())|$($peekState.BadgeTxt)|$($peekState.ProgAvailable)|$($peekState.ProgState)|$($peekState.ProgCount)|$dotKey"
    if ($sig -ne $peekState.LastRenderSig) {
        $peekState.LastRenderSig = $sig
        $peekForm.Invalidate($false)
    }
}

$animTimer = New-Object System.Windows.Forms.Timer
$animTimer.Interval = 18
$animTimer.Add_Tick({
    if ($peekState.AnimMode -eq "none") { $animTimer.Stop(); return }
    $peekState.AnimStep++
    $t = [Math]::Min(1.0, $peekState.AnimStep / [double]$peekState.AnimTotal)
    $ease = 1.0 - [Math]::Pow((1.0 - $t), 3)
    switch ($peekState.AnimMode) {
        "toPeek_fadeOut" {
            $form.Opacity = [Math]::Max(0.0, $baseWidgetOpacity * (1.0 - $t))
            if ($t -ge 1.0) {
                $form.Hide(); $form.Opacity = $baseWidgetOpacity
                $peekForm.Location = New-Object System.Drawing.Point($peekState.HiddenX, $peekState.PeekY)
                $peekForm.Opacity = 0.0; $peekForm.TopMost = $form.TopMost
                $peekForm.Show(); $peekForm.Invalidate()
                $peekState.AnimMode = "toPeek_slideIn"; $peekState.AnimStep = 0
            }
        }
        "toPeek_slideIn" {
            $cx = [int][Math]::Round($peekState.HiddenX + ($peekState.TargetX - $peekState.HiddenX) * $ease)
            $peekForm.Location = New-Object System.Drawing.Point($cx, $peekState.PeekY)
            $peekForm.Opacity = [Math]::Min(0.98, 0.98 * $ease)
            if ($t -ge 1.0) { $peekState.AnimMode = "none"; $animTimer.Stop() }
        }
        "toCard_slideOut" {
            $cx = [int][Math]::Round($peekState.TargetX + ($peekState.HiddenX - $peekState.TargetX) * $ease)
            $peekForm.Location = New-Object System.Drawing.Point($cx, $peekState.PeekY)
            $peekForm.Opacity = [Math]::Max(0.0, 0.98 * (1.0 - $t))
            if ($t -ge 1.0) {
                $peekForm.Hide(); $form.Opacity = 0.0; $form.Show(); $form.BringToFront()
                $peekState.AnimMode = "toCard_fadeIn"; $peekState.AnimStep = 0
            }
        }
        "toCard_fadeIn" {
            $form.Opacity = [Math]::Min($baseWidgetOpacity, $baseWidgetOpacity * $ease)
            if ($t -ge 1.0) { $form.Opacity = $baseWidgetOpacity; $peekState.AnimMode = "none"; $animTimer.Stop() }
        }
    }
})

$enterPeekMode = {
    if ($peekState.IsPeeking -or $peekState.AnimMode -ne "none" -or -not $form.Visible -or $dragState.dragging) { return }
    $wa = [System.Windows.Forms.Screen]::FromControl($form).WorkingArea
    $centerX = $form.Location.X + ($form.Width / 2)
    $peekState.Side = if ($centerX -lt ($wa.Left + $wa.Width / 2)) { "left" } else { "right" }
    $peekState.TargetX = if ($peekState.Side -eq "right") { $wa.Right - $peekForm.Width } else { $wa.Left }
    $peekState.HiddenX = if ($peekState.Side -eq "right") { $wa.Right + 6 } else { $wa.Left - $peekForm.Width - 6 }
    $peekState.PeekY = [Math]::Max($wa.Top + 10, [Math]::Min($wa.Bottom - $peekForm.Height - 10, $form.Location.Y + 40))
    $peekState.IsPeeking = $true; $peekState.AnimMode = "toPeek_fadeOut"; $peekState.AnimStep = 0
    $animTimer.Start()
}
$exitPeekMode = {
    if (-not $peekState.IsPeeking -or $peekState.AnimMode -eq "toCard_slideOut" -or $peekState.AnimMode -eq "toCard_fadeIn") { return }
    $peekState.IsPeeking = $false; $peekState.IdleSec = 0
    $peekState.AnimMode = "toCard_slideOut"; $peekState.AnimStep = 0
    $animTimer.Start()
}

$openWeb = { Start-Process "http://127.0.0.1:$webPort/" }
$peekForm.Add_MouseEnter($exitPeekMode)
$peekForm.Add_Click($exitPeekMode)
$btnWeb.Add_Click($openWeb)
$wApi.Add_DoubleClick($openWeb)
$wTok.Add_DoubleClick($openWeb)
$btnPin.Add_Click({
    $form.TopMost = -not $form.TopMost; $peekForm.TopMost = $form.TopMost
    $btnPin.Text = if ($form.TopMost) { "顶✓" } else { "顶" }
    & $saveWidgetPos
})
$btnMin.Add_Click({ $peekState.IsPeeking = $false; $peekForm.Hide(); $form.Hide() })

if (-not $cfg.widget -or $cfg.widget.enabled -ne $false) { $form.Show() }

# Tray Icon
$notifyIcon = New-Object System.Windows.Forms.NotifyIcon
$notifyIcon.Icon = [System.Drawing.SystemIcons]::Shield
$notifyIcon.Text = "网络与 API 监控: 运行中"
$notifyIcon.Visible = $true

$menu = New-Object System.Windows.Forms.ContextMenuStrip
$itemToggleWidget = $menu.Items.Add("显示/隐藏 桌面提示板")
$itemTogglePeek   = $menu.Items.Add("8秒贴边变安卓小人: 开")
$itemOpen         = $menu.Items.Add("打开监控面板 (http://127.0.0.1:$webPort)")
$itemIp           = $menu.Items.Add("重新检测 IP 纯净度")
$itemCfg          = $menu.Items.Add("打开配置文件")
$menu.Items.Add("-") | Out-Null
$itemExit = $menu.Items.Add("退出监控")
$notifyIcon.ContextMenuStrip = $menu

$itemToggleWidget.Add_Click({
    if ($form.Visible -or $peekState.IsPeeking) { $peekState.IsPeeking = $false; $peekForm.Hide(); $form.Hide() }
    else { $peekState.IdleSec = 0; $form.Show(); $form.BringToFront() }
})
$itemTogglePeek.Add_Click({
    $peekState.Enabled = -not $peekState.Enabled
    $itemTogglePeek.Text = if ($peekState.Enabled) { "8秒贴边变安卓小人: 开" } else { "8秒贴边变安卓小人: 关" }
    if (-not $peekState.Enabled -and $peekState.IsPeeking) { & $exitPeekMode }
})
$itemOpen.Add_Click($openWeb)
$notifyIcon.Add_DoubleClick({
    if ($peekState.IsPeeking) { & $exitPeekMode }
    elseif (-not $form.Visible) { $peekState.IdleSec = 0; $form.Show(); $form.BringToFront() }
    else { & $openWeb }
})
$itemIp.Add_Click({ $shared.TriggerIpRefresh = $true })
$itemCfg.Add_Click({ Start-Process notepad.exe $ConfigPath })

$st = @{
    GJob = $null; GHandle = $null; GBusy = $false
    IpJob = $null; IpHandle = $null; IpBusy = $false; LastIp = [DateTime]::MinValue
    ApiJob = $null; ApiHandle = $null; ApiBusy = $false; LastApi = [DateTime]::MinValue
    LastTok = [DateTime]::MinValue
    MaxPts = if ($cfg.maxHistoryPoints -gt 20) { [int]$cfg.maxHistoryPoints } else { 300 }
    IsDown = $false
    DownSince = [DateTime]::MinValue
    LastErrCode = ""
    LastErrLogAt = [DateTime]::MinValue
    ConsecFails = 0
}

$itemExit.Add_Click({
    $shared.Running = $false
    $animTimer.Stop(); $gTimer.Stop(); $pollTimer.Stop()
    $peekForm.Close(); $peekForm.Dispose(); $form.Close(); $form.Dispose()
    $notifyIcon.Visible = $false; $notifyIcon.Dispose()
    try { (Invoke-WebRequest -Uri "http://127.0.0.1:$webPort/api/network" -TimeoutSec 1 -UseBasicParsing) | Out-Null } catch {}
    [System.Windows.Forms.Application]::Exit()
})

# 1-Second Google Ping + 8s Idle Check Timer
$gTimer = New-Object System.Windows.Forms.Timer
$gTimer.Interval = if ($cfg.googleIntervalMs -ge 500) { [int]$cfg.googleIntervalMs } else { 1000 }
$gTimer.Add_Tick({
    # 1s live agent progress check
    try {
        $pg = Get-LiveAgentProgress
        $shared.AgentProgressJson = ($pg | ConvertTo-Json -Compress)
        $peekState.ProgAvailable = [bool]$pg.available
        $peekState.ProgState = [string]$pg.state
        $peekState.ProgCount = [int]$pg.runningCount
        $peekState.ProgDotTick++
        if ($pg.available) {
            if ($pg.state -eq "running") {
                $dots = "." * (($peekState.ProgDotTick % 3) + 1)
                $wProg.Text = "处理进度: ● $($pg.runningCount)个任务进行中$dots ($($pg.updatedAt))"
                $wProg.ForeColor = $clrAccent
            } else {
                $wProg.Text = "处理进度: ✓ 全部完成 ($($pg.updatedAt))"
                $wProg.ForeColor = $clrOk
            }
        } else {
            $wProg.Text = "处理进度: 未检测到本地会话"
            $wProg.ForeColor = $clrMuted
        }
        & $requestPeekRedraw
    } catch {}

    if ($peekState.Enabled -and $form.Visible -and -not $peekState.IsPeeking -and -not $dragState.dragging) {
        $mp = [System.Windows.Forms.Control]::MousePosition
        if ($form.Bounds.Contains($mp)) { $peekState.IdleSec = 0 }
        else {
            $peekState.IdleSec++
            if ($peekState.IdleSec -ge 8) { & $enterPeekMode }
        }
    }
    if ($st.GBusy) { return }
    # Refresh system proxy dynamically so toggling System Proxy takes effect within 1 second
    $shared.ProxyUri = Resolve-ProxyUri $cfg
    $st.GBusy = $true
    $ps = [powershell]::Create()
    [void]$ps.AddScript($googleProbeBlock).AddArgument($cfg.googleTestUrl).AddArgument($shared.ProxyUri).AddArgument($cfg.timeoutMs)
    $st.GJob = $ps; $st.GHandle = $ps.BeginInvoke()
})

# Main Poll Timer (250ms)
$pollTimer = New-Object System.Windows.Forms.Timer
$pollTimer.Interval = 250
$pollTimer.Add_Tick({
    # 1. Google 1s result
    if ($st.GBusy -and $st.GHandle -and $st.GHandle.IsCompleted) {
        try {
            $out = $st.GJob.EndInvoke($st.GHandle)
            if ($out -and $out.Count -gt 0) {
                $pt = $out[0]
                [void]$shared.GoogleHistory.Add($pt)
                while ($shared.GoogleHistory.Count -gt $st.MaxPts) { $shared.GoogleHistory.RemoveAt(0) }
                $arr = $shared.GoogleHistory.ToArray()
                $okArr = @($arr | Where-Object { $_.ok })
                $tot = [Math]::Max(1, @($arr).Count)
                $okCnt = @($okArr).Count
                $uptime = [Math]::Round(($okCnt / $tot) * 100, 1)
                $loss = [Math]::Round(100 - $uptime, 1)
                $avgMs = -1; $minMs = -1; $maxMs = -1; $jitter = 0
                if ($okCnt -gt 0) {
                    $m = $okArr | Measure-Object -Property ms -Average -Minimum -Maximum
                    $avgMs = [int][Math]::Round($m.Average)
                    $minMs = [int]$m.Minimum
                    $maxMs = [int]$m.Maximum
                    if ($okCnt -gt 1) {
                        $diffSum = 0
                        for ($i = 1; $i -lt $okCnt; $i++) { $diffSum += [Math]::Abs($okArr[$i].ms - $okArr[$i - 1].ms) }
                        $jitter = [int][Math]::Round($diffSum / ($okCnt - 1))
                    }
                }
                $recent = if (@($arr).Count -gt 90) { $arr[(@($arr).Count - 90)..(@($arr).Count - 1)] } else { $arr }
                $sumObj = [PSCustomObject]@{
                    ok        = $pt.ok
                    ms        = $pt.ms
                    err       = $pt.err
                    avgMs     = $avgMs
                    minMs     = $minMs
                    maxMs     = $maxMs
                    jitterMs  = $jitter
                    uptimePct = $uptime
                    lossPct   = $loss
                    ts        = $pt.ts
                    history   = $recent
                }
                $shared.GoogleSummaryJson = ($sumObj | ConvertTo-Json -Depth 4 -Compress)
                $tip = if ($pt.ok) { "Google: $($pt.ms)ms | 波动 ±${jitter}ms | 稳 ${uptime}%" } else { "Google: 连接超时" }
                $notifyIcon.Text = if ($tip.Length -gt 60) { $tip.Substring(0, 60) } else { $tip }

                # Sync desktop widget & Android peeking badge
                $highLat = ($pt.ok -and $cfg.highLatencyMs -gt 0 -and $pt.ms -ge [int]$cfg.highLatencyMs)
                $wDot.ForeColor = if (-not $pt.ok) { $clrErr } elseif ($highLat) { $clrWarn } else { $clrOk }
                $wGoogle.Text = if ($pt.ok) { "Google: $($pt.ms)ms  (min $minMs / max $maxMs)" } else { "Google: 连接超时!" }
                $wGoogle.ForeColor = if (-not $pt.ok) { $clrErr } elseif ($highLat) { $clrWarn } else { $clrText }
                $wJitter.Text = "波动: ±${jitter}ms  |  均值: ${avgMs}ms  |  稳: ${uptime}%"

                $peekState.StatusClr = if (-not $pt.ok) { $clrErr } elseif ($highLat) { $clrWarn } else { [System.Drawing.Color]::FromArgb(61, 220, 132) }
                $peekState.BadgeTxt = if (-not $pt.ok) { "离线" } else { "$($pt.ms)ms" }
                & $requestPeekRedraw

                # Disconnect / Recovery structured logging with Chinese error code explanations
                if (-not $pt.ok) {
                    $st.ConsecFails++
                    $cl = Classify-NetError $pt.err $shared.ProxyUri
                    if (-not $st.IsDown -and $st.ConsecFails -ge 2) {
                        $st.IsDown = $true
                        $st.DownSince = Get-Date
                        $st.LastErrCode = $cl.code
                        $st.LastErrLogAt = Get-Date
                        Add-DisconnectLog "ERROR" $cl.code $cl.reason $cl.explain $pt.err
                    } elseif ($st.IsDown) {
                        if ($cl.code -ne $st.LastErrCode -or (((Get-Date) - $st.LastErrLogAt).TotalSeconds -ge 60)) {
                            $st.LastErrCode = $cl.code
                            $st.LastErrLogAt = Get-Date
                            Add-DisconnectLog "ERROR" $cl.code $cl.reason $cl.explain $pt.err
                        }
                    }
                } else {
                    if ($st.IsDown) {
                        $durSec = [int][Math]::Round(((Get-Date) - $st.DownSince).TotalSeconds)
                        Add-DisconnectLog "INFO" "RECOVERED" "代理与网络已恢复正常" "本次掉线持续约 ${durSec} 秒，当前 Google 延迟 $($pt.ms) ms。" "ok ($($pt.ms)ms)"
                        $st.IsDown = $false
                        $st.LastErrCode = ""
                    }
                    $st.ConsecFails = 0
                }
            }
        } catch {} finally {
            if ($st.GJob) { $st.GJob.Dispose() }
            $st.GJob = $null; $st.GHandle = $null; $st.GBusy = $false
        }
    }

    # 2. IP Purity & Town Location refresh
    $ipInt = if ($cfg.ipCheckIntervalMinutes -gt 0) { [int]$cfg.ipCheckIntervalMinutes } else { 5 }
    if (-not $st.IpBusy -and ($shared.TriggerIpRefresh -or (((Get-Date) - $st.LastIp).TotalMinutes -ge $ipInt))) {
        $shared.TriggerIpRefresh = $false
        $shared.ProxyUri = Resolve-ProxyUri $cfg
        $st.IpBusy = $true
        $ps = [powershell]::Create()
        [void]$ps.AddScript($ipPurityBlock).AddArgument($shared.ProxyUri)
        $st.IpJob = $ps; $st.IpHandle = $ps.BeginInvoke()
    }
    if ($st.IpBusy -and $st.IpHandle -and $st.IpHandle.IsCompleted) {
        try {
            $out = $st.IpJob.EndInvoke($st.IpHandle)
            if ($out -and $out.Count -gt 0) {
                $ipObj = $out[0]
                $shared.IpPurityJson = ($ipObj | ConvertTo-Json -Depth 4 -Compress)
                if ($ipObj.ok) {
                    $wIp.Text = "IP: $($ipObj.ip)  ($($ipObj.ipType))"
                    $locShort = if ($ipObj.fullLocation.Length -gt 24) { $ipObj.fullLocation.Substring(0, 24) } else { $ipObj.fullLocation }
                    $wLoc.Text = "地区: $locShort"
                    $rsTxt = if ($ipObj.riskScore -ge 0) { "风险分 $($ipObj.riskScore)/100" } else { "" }
                    $wPurity.Text = "纯净度: $($ipObj.purityLabel) $rsTxt"
                    $wPurity.ForeColor = if ($ipObj.purityLevel -eq "err") { $clrErr } elseif ($ipObj.purityLevel -eq "warn") { $clrWarn } else { $clrOk }
                    $st.LastIp = Get-Date
                } else {
                    $wIp.Text = "IP: 检测超时，10秒后自动重试..."
                    $st.LastIp = (Get-Date).AddMinutes(-$ipInt).AddSeconds(10)
                }
            }
        } catch {
            $st.LastIp = (Get-Date).AddMinutes(-$ipInt).AddSeconds(10)
        } finally {
            if ($st.IpJob) { $st.IpJob.Dispose() }
            $st.IpJob = $null; $st.IpHandle = $null; $st.IpBusy = $false
        }
    }

    # 3. API Balances refresh
    $apiInt = if ($cfg.apiCheckIntervalMinutes -gt 0) { [int]$cfg.apiCheckIntervalMinutes } else { 5 }
    if (-not $st.ApiBusy -and ($shared.TriggerApiRefresh -or (((Get-Date) - $st.LastApi).TotalMinutes -ge $apiInt))) {
        $shared.TriggerApiRefresh = $false
        $snap = @()
        [System.Threading.Monitor]::Enter($shared.SyncRoot)
        try { if ($null -ne $shared.ApiEntries) { foreach ($a in $shared.ApiEntries) { $snap += $a } } } finally { [System.Threading.Monitor]::Exit($shared.SyncRoot) }
        if ($snap.Count -gt 0) {
            $st.ApiBusy = $true
            $ps = [powershell]::Create()
            [void]$ps.AddScript({
                param($Entries, $ProxyUri)
                [System.Net.ServicePointManager]::SecurityProtocol = [System.Net.SecurityProtocolType]::Tls12
                $res = @()
                foreach ($Entry in $Entries) {
                    $nowStr = (Get-Date).ToString("HH:mm:ss")
                    $Entry.lastChecked = $nowStr
                    if ($Entry.provider -eq "custom") {
                        $b = [double]$Entry.budget; $rem = if ($null -ne $Entry.lastBalance) { [double]$Entry.lastBalance } else { 0 }
                        $Entry.usedPct = if ($b -gt 0) { [Math]::Min(100, [Math]::Max(0, [Math]::Round((($b - $rem) / $b) * 100, 1))) } else { 0 }
                        $Entry.isAvailable = ($rem -gt 0 -or $b -eq 0); $Entry.lastError = ""; $res += $Entry; continue
                    }
                    if ($Entry.provider -eq "kimi") {
                        $ep = if ($Entry.endpoint) { $Entry.endpoint } else { "https://api.moonshot.cn/v1/users/me/balance" }
                        $r = $null
                        try {
                            $req = [System.Net.HttpWebRequest]::Create($ep)
                            $req.Method = "GET"; $req.Timeout = 7000; $req.Headers.Add("Authorization", "Bearer $($Entry.apiKey)")
                            if ($Entry.useProxy -and $ProxyUri) { $req.Proxy = New-Object System.Net.WebProxy($ProxyUri) }
                            $r = $req.GetResponse()
                            $sr = New-Object System.IO.StreamReader($r.GetResponseStream(), [System.Text.Encoding]::UTF8)
                            $d = ($sr.ReadToEnd()) | ConvertFrom-Json; $sr.Close()
                            if ($d.data -and $null -ne $d.data.available_balance) {
                                $Entry.currency = "CNY"
                                $Entry.lastBalance = [Math]::Round([double]$d.data.available_balance, 2)
                                $Entry.isAvailable = ($Entry.lastBalance -gt 0)
                                $b = [double]$Entry.budget
                                $Entry.usedPct = if ($b -gt 0) { [Math]::Min(100, [Math]::Round(([Math]::Max(0, $b - $Entry.lastBalance) / $b) * 100, 1)) } else { 0 }
                            } else { $Entry.isAvailable = $true }
                            $Entry.lastError = ""
                        } catch { $Entry.isAvailable = $false; $Entry.lastError = $_.Exception.Message } finally { if ($r) { $r.Dispose() } }
                        $res += $Entry; continue
                    }
                    if ($Entry.provider -eq "gemini") {
                        $ep = if ($Entry.endpoint) { $Entry.endpoint } else { "https://generativelanguage.googleapis.com/v1beta/models" }
                        $r = $null
                        try {
                            $sw = [System.Diagnostics.Stopwatch]::StartNew()
                            $req = [System.Net.HttpWebRequest]::Create($ep)
                            $req.Method = "GET"; $req.Timeout = 7000; $req.Headers.Add("x-goog-api-key", "$($Entry.apiKey)")
                            if ($Entry.useProxy -and $ProxyUri) { $req.Proxy = New-Object System.Net.WebProxy($ProxyUri) }
                            $r = $req.GetResponse(); $sw.Stop()
                            $sr = New-Object System.IO.StreamReader($r.GetResponseStream(), [System.Text.Encoding]::UTF8)
                            $d = ($sr.ReadToEnd()) | ConvertFrom-Json; $sr.Close()
                            $cnt = if ($d.models) { @($d.models).Count } else { 0 }
                            $Entry.isAvailable = ($cnt -gt 0); $Entry.lastError = ""
                            $Entry.lastChecked = "$nowStr (有效 · ${cnt}模型 · $($sw.ElapsedMilliseconds)ms)"
                            $b = [double]$Entry.budget; $rem = if ($null -ne $Entry.lastBalance) { [double]$Entry.lastBalance } else { 0 }
                            $Entry.usedPct = if ($b -gt 0 -and $null -ne $Entry.lastBalance) { [Math]::Min(100, [Math]::Max(0, [Math]::Round((($b - $rem) / $b) * 100, 1))) } else { 0 }
                        } catch { $Entry.isAvailable = $false; $Entry.lastError = $_.Exception.Message } finally { if ($r) { $r.Dispose() } }
                        $res += $Entry; continue
                    }
                    if ($Entry.provider -in @("antdigital", "openai", "grok", "minimax", "huawei")) {
                        $defEp = switch ($Entry.provider) {
                            "openai"     { "https://api.openai.com/v1/models" }
                            "grok"       { "https://api.x.ai/v1/models" }
                            "minimax"    { "https://api.minimaxi.com/v1/models" }
                            "huawei"     { "https://api.modelarts-maas.com/v1/models" }
                            default      { "https://maas-api.antdigital.com/v1/models" }
                        }
                        $ep = if ($Entry.endpoint) { $Entry.endpoint } else { $defEp }
                        $r = $null
                        try {
                            $sw = [System.Diagnostics.Stopwatch]::StartNew()
                            $req = [System.Net.HttpWebRequest]::Create($ep)
                            $req.Method = "GET"; $req.Timeout = 7000; $req.Headers.Add("Authorization", "Bearer $($Entry.apiKey)")
                            if ($Entry.useProxy -and $ProxyUri) { $req.Proxy = New-Object System.Net.WebProxy($ProxyUri) }
                            $r = $req.GetResponse(); $sw.Stop()
                            $sr = New-Object System.IO.StreamReader($r.GetResponseStream(), [System.Text.Encoding]::UTF8)
                            $d = ($sr.ReadToEnd()) | ConvertFrom-Json; $sr.Close()
                            $cnt = if ($d.data) { @($d.data).Count } else { 1 }
                            $Entry.isAvailable = ($cnt -gt 0); $Entry.lastError = ""
                            $Entry.lastChecked = "$nowStr (有效 · ${cnt}模型 · $($sw.ElapsedMilliseconds)ms)"
                            $b = [double]$Entry.budget; $rem = if ($null -ne $Entry.lastBalance) { [double]$Entry.lastBalance } else { 0 }
                            $Entry.usedPct = if ($b -gt 0 -and $null -ne $Entry.lastBalance) { [Math]::Min(100, [Math]::Max(0, [Math]::Round((($b - $rem) / $b) * 100, 1))) } else { 0 }
                        } catch { $Entry.isAvailable = $false; $Entry.lastError = $_.Exception.Message } finally { if ($r) { $r.Dispose() } }
                        $res += $Entry; continue
                    }
                    # DeepSeek Official
                    $ep = if ($Entry.endpoint) { $Entry.endpoint } else { "https://api.deepseek.com/user/balance" }
                    $r = $null
                    try {
                        $req = [System.Net.HttpWebRequest]::Create($ep)
                        $req.Method = "GET"; $req.Timeout = 7000; $req.Headers.Add("Authorization", "Bearer $($Entry.apiKey)")
                        if ($Entry.useProxy -and $ProxyUri) { $req.Proxy = New-Object System.Net.WebProxy($ProxyUri) }
                        $r = $req.GetResponse()
                        $sr = New-Object System.IO.StreamReader($r.GetResponseStream(), [System.Text.Encoding]::UTF8)
                        $d = ($sr.ReadToEnd()) | ConvertFrom-Json; $sr.Close()
                        $Entry.isAvailable = [bool]$d.is_available
                        if ($d.balance_infos -and $d.balance_infos.Count -gt 0) {
                            $bi = $d.balance_infos[0]
                            $Entry.currency = $bi.currency; $Entry.lastBalance = [double]$bi.total_balance
                            $b = [double]$Entry.budget
                            $Entry.usedPct = if ($b -gt 0) { [Math]::Min(100, [Math]::Round(([Math]::Max(0, $b - $Entry.lastBalance) / $b) * 100, 1)) } else { 0 }
                        }
                        $Entry.lastError = ""
                    } catch { $Entry.isAvailable = $false; $Entry.lastError = $_.Exception.Message } finally { if ($r) { $r.Dispose() } }
                    $res += $Entry
                }
                return $res
            }).AddArgument($snap).AddArgument($shared.ProxyUri)
            $st.ApiJob = $ps; $st.ApiHandle = $ps.BeginInvoke()
        } else { $st.LastApi = Get-Date }
    }
    if ($st.ApiBusy -and $st.ApiHandle -and $st.ApiHandle.IsCompleted) {
        try {
            $out = $st.ApiJob.EndInvoke($st.ApiHandle)
            if ($out) {
                [System.Threading.Monitor]::Enter($shared.SyncRoot)
                try {
                    foreach ($u in $out) {
                        for ($i = 0; $i -lt $shared.ApiEntries.Count; $i++) {
                            if ($shared.ApiEntries[$i].id -eq $u.id) { $shared.ApiEntries[$i] = $u; break }
                        }
                    }
                    Save-ApiEntries $shared.ApiEntries
                } finally { [System.Threading.Monitor]::Exit($shared.SyncRoot) }
                if ($shared.ApiEntries.Count -gt 0) {
                    $a0 = $shared.ApiEntries[0]
                    if ($a0.lastError) { $wApi.Text = "$($a0.name): 查询失败"; $wApi.ForeColor = $clrErr }
                    elseif ($null -ne $a0.lastBalance) {
                        $sym = if ($a0.currency -eq "USD") { "$" } else { "¥" }
                        $wApi.Text = "$($a0.name): $sym$($a0.lastBalance) (已用 $($a0.usedPct)%)"
                        $wApi.ForeColor = $clrPurp
                    } else { $wApi.Text = "$($a0.name): 有效可用"; $wApi.ForeColor = $clrOk }
                }
            }
        } catch {} finally {
            if ($st.ApiJob) { $st.ApiJob.Dispose() }
            $st.ApiJob = $null; $st.ApiHandle = $null; $st.ApiBusy = $false; $st.LastApi = Get-Date
        }
    }

    # 4. Today Token & RMB cost scan (every 10s or on demand)
    if ($shared.TriggerTokenScan -or (((Get-Date) - $st.LastTok).TotalSeconds -ge 10)) {
        $shared.TriggerTokenScan = $false
        $st.LastTok = Get-Date
        try {
            $ts = & $tokenScanBlock $shared.TokenPricing
            $shared.TokenStatsJson = ($ts | ConvertTo-Json -Compress)
            function Fmt-T($v) {
                if ($v -ge 1000000) { return "$([Math]::Round($v / 1000000.0, 2))M" }
                if ($v -ge 1000) { return "$([Math]::Round($v / 1000.0, 1))K" }
                return "$v"
            }
            $wTok.Text  = "日:$(Fmt-T $ts.todayTotalTok)(¥$($ts.todayCny)) | 月:$(Fmt-T $ts.monthTotalTok)(¥$($ts.monthCny))"
            $wTok2.Text = "年:$(Fmt-T $ts.yearTotalTok)(¥$($ts.yearCny)) | 对话:$($ts.todayUserMsgs)/$($ts.monthUserMsgs)次"
        } catch {}
    }
})

Add-DisconnectLog "INFO" "STARTUP" "监控服务已启动" "开始每秒检测境外 Google 连通性，并自动记录代理/网络掉线原因与报错代码。" "proxy=$($shared.ProxyUri)"
$pollTimer.Start()
$gTimer.Start()

try {
    [System.Windows.Forms.Application]::Run()
} finally {
    $shared.Running = $false
    try { $httpPs.Dispose() } catch {}
    if ($mutex) { try { $mutex.ReleaseMutex() } catch {}; $mutex.Dispose() }
}
