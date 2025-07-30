import { Component } from '@angular/core';
import { CommonModule } from '@angular/common';

// Dummy data for now (replace with API call later)
const dummyData = {
  "status": "completed",
  "target": "http://zero.webappsecurity.com",
  "results": {
    "zap": {
      "@programName": "ZAP",
      "@version": "2.16.1",
      "@generated": "Wed, 30 Jul 2025 08:40:14",
      "site": [
        {
          "@name": "http://zero.webappsecurity.com",
          "@host": "zero.webappsecurity.com",
          "@port": "80",
          "@ssl": "false",
          "alerts": [
            {
              "pluginid": "10038",
              "alertRef": "10038-1",
              "alert": "Content Security Policy (CSP) Header Not Set",
              "name": "Content Security Policy (CSP) Header Not Set",
              "riskcode": "2",
              "confidence": "3",
              "riskdesc": "Medium (High)",
              "desc": "<p>Content Security Policy (CSP) is an added layer of security that helps to detect and mitigate certain types of attacks, including Cross Site Scripting (XSS) and data injection attacks. These attacks are used for everything from data theft to site defacement or distribution of malware. CSP provides a set of standard HTTP headers that allow website owners to declare approved sources of content that browsers should be allowed to load on that page — covered types are JavaScript, CSS, HTML frames, fonts, images and embeddable objects such as Java applets, ActiveX, audio and video files.</p>",
              "instances": [
                {
                  "id": "1",
                  "uri": "http://zero.webappsecurity.com",
                  "method": "GET",
                  "param": "",
                  "attack": "",
                  "evidence": "",
                  "otherinfo": ""
                },
                {
                  "id": "24",
                  "uri": "http://zero.webappsecurity.com/",
                  "method": "GET",
                  "param": "",
                  "attack": "",
                  "evidence": "",
                  "otherinfo": ""
                },
                {
                  "id": "40",
                  "uri": "http://zero.webappsecurity.com/index.html",
                  "method": "GET",
                  "param": "",
                  "attack": "",
                  "evidence": "",
                  "otherinfo": ""
                },
                {
                  "id": "6",
                  "uri": "http://zero.webappsecurity.com/robots.txt",
                  "method": "GET",
                  "param": "",
                  "attack": "",
                  "evidence": "",
                  "otherinfo": ""
                },
                {
                  "id": "38",
                  "uri": "http://zero.webappsecurity.com/search.html?searchTerm=ZAP",
                  "method": "GET",
                  "param": "",
                  "attack": "",
                  "evidence": "",
                  "otherinfo": ""
                },
                {
                  "id": "8",
                  "uri": "http://zero.webappsecurity.com/sitemap.xml",
                  "method": "GET",
                  "param": "",
                  "attack": "",
                  "evidence": "",
                  "otherinfo": ""
                }
              ],
              "count": "6",
              "solution": "<p>Ensure that your web server, application server, load balancer, etc. is configured to set the Content-Security-Policy header.</p>",
              "otherinfo": "",
              "reference": "<p>https://developer.mozilla.org/en-US/docs/Web/Security/CSP/Introducing_Content_Security_Policy</p><p>https://cheatsheetseries.owasp.org/cheatsheets/Content_Security_Policy_Cheat_Sheet.html</p><p>https://www.w3.org/TR/CSP/</p><p>https://w3c.github.io/webappsec-csp/</p><p>https://web.dev/articles/csp</p><p>https://caniuse.com/#feat=contentsecuritypolicy</p><p>https://content-security-policy.com/</p>",
              "cweid": "693",
              "wascid": "15",
              "sourceid": "1"
            },
            {
              "pluginid": "10098",
              "alertRef": "10098",
              "alert": "Cross-Domain Misconfiguration",
              "name": "Cross-Domain Misconfiguration",
              "riskcode": "2",
              "confidence": "2",
              "riskdesc": "Medium (Medium)",
              "desc": "<p>Web browser data loading may be possible, due to a Cross Origin Resource Sharing (CORS) misconfiguration on the web server.</p>",
              "instances": [
                {
                  "id": "2",
                  "uri": "http://zero.webappsecurity.com",
                  "method": "GET",
                  "param": "",
                  "attack": "",
                  "evidence": "Access-Control-Allow-Origin: *",
                  "otherinfo": "The CORS misconfiguration on the web server permits cross-domain read requests from arbitrary third party domains, using unauthenticated APIs on this domain. Web browser implementations do not permit arbitrary third parties to read the response from authenticated APIs, however. This reduces the risk somewhat. This misconfiguration could be used by an attacker to access data that is available in an unauthenticated manner, but which uses some other form of security, such as IP address white-listing."
                },
                {
                  "id": "27",
                  "uri": "http://zero.webappsecurity.com/",
                  "method": "GET",
                  "param": "",
                  "attack": "",
                  "evidence": "Access-Control-Allow-Origin: *",
                  "otherinfo": "The CORS misconfiguration on the web server permits cross-domain read requests from arbitrary third party domains, using unauthenticated APIs on this domain. Web browser implementations do not permit arbitrary third parties to read the response from authenticated APIs, however. This reduces the risk somewhat. This misconfiguration could be used by an attacker to access data that is available in an unauthenticated manner, but which uses some other form of security, such as IP address white-listing."
                },
                {
                  "id": "41",
                  "uri": "http://zero.webappsecurity.com/index.html",
                  "method": "GET",
                  "param": "",
                  "attack": "",
                  "evidence": "Access-Control-Allow-Origin: *",
                  "otherinfo": "The CORS misconfiguration on the web server permits cross-domain read requests from arbitrary third party domains, using unauthenticated APIs on this domain. Web browser implementations do not permit arbitrary third parties to read the response from authenticated APIs, however. This reduces the risk somewhat. This misconfiguration could be used by an attacker to access data that is available in an unauthenticated manner, but which uses some other form of security, such as IP address white-listing."
                },
                {
                  "id": "52",
                  "uri": "http://zero.webappsecurity.com/resources/css/bootstrap.min.css",
                  "method": "GET",
                  "param": "",
                  "attack": "",
                  "evidence": "Access-Control-Allow-Origin: *",
                  "otherinfo": "The CORS misconfiguration on the web server permits cross-domain read requests from arbitrary third party domains, using unauthenticated APIs on this domain. Web browser implementations do not permit arbitrary third parties to read the response from authenticated APIs, however. This reduces the risk somewhat. This misconfiguration could be used by an attacker to access data that is available in an unauthenticated manner, but which uses some other form of security, such as IP address white-listing."
                },
                {
                  "id": "17",
                  "uri": "http://zero.webappsecurity.com/resources/css/font-awesome.css",
                  "method": "GET",
                  "param": "",
                  "attack": "",
                  "evidence": "Access-Control-Allow-Origin: *",
                  "otherinfo": "The CORS misconfiguration on the web server permits cross-domain read requests from arbitrary third party domains, using unauthenticated APIs on this domain. Web browser implementations do not permit arbitrary third parties to read the response from authenticated APIs, however. This reduces the risk somewhat. This misconfiguration could be used by an attacker to access data that is available in an unauthenticated manner, but which uses some other form of security, such as IP address white-listing."
                },
                {
                  "id": "16",
                  "uri": "http://zero.webappsecurity.com/resources/css/main.css",
                  "method": "GET",
                  "param": "",
                  "attack": "",
                  "evidence": "Access-Control-Allow-Origin: *",
                  "otherinfo": "The CORS misconfiguration on the web server permits cross-domain read requests from arbitrary third party domains, using unauthenticated APIs on this domain. Web browser implementations do not permit arbitrary third parties to read the response from authenticated APIs, however. This reduces the risk somewhat. This misconfiguration could be used by an attacker to access data that is available in an unauthenticated manner, but which uses some other form of security, such as IP address white-listing."
                },
                {
                  "id": "47",
                  "uri": "http://zero.webappsecurity.com/resources/img/main_carousel_1.jpg",
                  "method": "GET",
                  "param": "",
                  "attack": "",
                  "evidence": "Access-Control-Allow-Origin: *",
                  "otherinfo": "The CORS misconfiguration on the web server permits cross-domain read requests from arbitrary third party domains, using unauthenticated APIs on this domain. Web browser implementations do not permit arbitrary third parties to read the response from authenticated APIs, however. This reduces the risk somewhat. This misconfiguration could be used by an attacker to access data that is available in an unauthenticated manner, but which uses some other form of security, such as IP address white-listing."
                },
                {
                  "id": "51",
                  "uri": "http://zero.webappsecurity.com/resources/img/main_carousel_2.jpg",
                  "method": "GET",
                  "param": "",
                  "attack": "",
                  "evidence": "Access-Control-Allow-Origin: *",
                  "otherinfo": "The CORS misconfiguration on the web server permits cross-domain read requests from arbitrary third party domains, using unauthenticated APIs on this domain. Web browser implementations do not permit arbitrary third parties to read the response from authenticated APIs, however. This reduces the risk somewhat. This misconfiguration could be used by an attacker to access data that is available in an unauthenticated manner, but which uses some other form of security, such as IP address white-listing."
                },
                {
                  "id": "50",
                  "uri": "http://zero.webappsecurity.com/resources/img/main_carousel_3.jpg",
                  "method": "GET",
                  "param": "",
                  "attack": "",
                  "evidence": "Access-Control-Allow-Origin: *",
                  "otherinfo": "The CORS misconfiguration on the web server permits cross-domain read requests from arbitrary third party domains, using unauthenticated APIs on this domain. Web browser implementations do not permit arbitrary third parties to read the response from authenticated APIs, however. This reduces the risk somewhat. This misconfiguration could be used by an attacker to access data that is available in an unauthenticated manner, but which uses some other form of security, such as IP address white-listing."
                },
                {
                  "id": "32",
                  "uri": "http://zero.webappsecurity.com/resources/js/bootstrap.min.js",
                  "method": "GET",
                  "param": "",
                  "attack": "",
                  "evidence": "Access-Control-Allow-Origin: *",
                  "otherinfo": "The CORS misconfiguration on the web server permits cross-domain read requests from arbitrary third party domains, using unauthenticated APIs on this domain. Web browser implementations do not permit arbitrary third parties to read the response from authenticated APIs, however. This reduces the risk somewhat. This misconfiguration could be used by an attacker to access data that is available in an unauthenticated manner, but which uses some other form of security, such as IP address white-listing."
                },
                {
                  "id": "55",
                  "uri": "http://zero.webappsecurity.com/resources/js/jquery-1.8.2.min.js",
                  "method": "GET",
                  "param": "",
                  "attack": "",
                  "evidence": "Access-Control-Allow-Origin: *",
                  "otherinfo": "The CORS misconfiguration on the web server permits cross-domain read requests from arbitrary third party domains, using unauthenticated APIs on this domain. Web browser implementations do not permit arbitrary third parties to read the response from authenticated APIs, however. This reduces the risk somewhat. This misconfiguration could be used by an attacker to access data that is available in an unauthenticated manner, but which uses some other form of security, such as IP address white-listing."
                },
                {
                  "id": "20",
                  "uri": "http://zero.webappsecurity.com/resources/js/placeholders.min.js",
                  "method": "GET",
                  "param": "",
                  "attack": "",
                  "evidence": "Access-Control-Allow-Origin: *",
                  "otherinfo": "The CORS misconfiguration on the web server permits cross-domain read requests from arbitrary third party domains, using unauthenticated APIs on this domain. Web browser implementations do not permit arbitrary third parties to read the response from authenticated APIs, however. This reduces the risk somewhat. This misconfiguration could be used by an attacker to access data that is available in an unauthenticated manner, but which uses some other form of security, such as IP address white-listing."
                },
                {
                  "id": "7",
                  "uri": "http://zero.webappsecurity.com/robots.txt",
                  "method": "GET",
                  "param": "",
                  "attack": "",
                  "evidence": "Access-Control-Allow-Origin: *",
                  "otherinfo": "The CORS misconfiguration on the web server permits cross-domain read requests from arbitrary third party domains, using unauthenticated APIs on this domain. Web browser implementations do not permit arbitrary third parties to read the response from authenticated APIs, however. This reduces the risk somewhat. This misconfiguration could be used by an attacker to access data that is available in an unauthenticated manner, but which uses some other form of security, such as IP address white-listing."
                },
                {
                  "id": "39",
                  "uri": "http://zero.webappsecurity.com/search.html?searchTerm=ZAP",
                  "method": "GET",
                  "param": "",
                  "attack": "",
                  "evidence": "Access-Control-Allow-Origin: *",
                  "otherinfo": "The CORS misconfiguration on the web server permits cross-domain read requests from arbitrary third party domains, using unauthenticated APIs on this domain. Web browser implementations do not permit arbitrary third parties to read the response from authenticated APIs, however. This reduces the risk somewhat. This misconfiguration could be used by an attacker to access data that is available in an unauthenticated manner, but which uses some other form of security, such as IP address white-listing."
                },
                {
                  "id": "9",
                  "uri": "http://zero.webappsecurity.com/sitemap.xml",
                  "method": "GET",
                  "param": "",
                  "attack": "",
                  "evidence": "Access-Control-Allow-Origin: *",
                  "otherinfo": "The CORS misconfiguration on the web server permits cross-domain read requests from arbitrary third party domains, using unauthenticated APIs on this domain. Web browser implementations do not permit arbitrary third parties to read the response from authenticated APIs, however. This reduces the risk somewhat. This misconfiguration could be used by an attacker to access data that is available in an unauthenticated manner, but which uses some other form of security, such as IP address white-listing."
                }
              ],
              "count": "15",
              "solution": "<p>Ensure that sensitive data is not available in an unauthenticated manner (using IP address white-listing, for instance).</p><p>Configure the \"Access-Control-Allow-Origin\" HTTP header to a more restrictive set of domains, or remove all CORS headers entirely, to allow the web browser to enforce the Same Origin Policy (SOP) in a more restrictive manner.</p>",
              "otherinfo": "<p>The CORS misconfiguration on the web server permits cross-domain read requests from arbitrary third party domains, using unauthenticated APIs on this domain. Web browser implementations do not permit arbitrary third parties to read the response from authenticated APIs, however. This reduces the risk somewhat. This misconfiguration could be used by an attacker to access data that is available in an unauthenticated manner, but which uses some other form of security, such as IP address white-listing.</p>",
              "reference": "<p>https://vulncat.fortify.com/en/detail?id=desc.config.dotnet.html5_overly_permissive_cors_policy</p>",
              "cweid": "264",
              "wascid": "14",
              "sourceid": "1"
            },
            {
              "pluginid": "40035",
              "alertRef": "40035",
              "alert": "Hidden File Found",
              "name": "Hidden File Found",
              "riskcode": "2",
              "confidence": "3",
              "riskdesc": "Medium (High)",
              "desc": "<p>A sensitive file was identified as accessible or available. This may leak administrative, configuration, or credential information which can be leveraged by a malicious individual to further attack the system or conduct social engineering efforts.</p>",
              "instances": [
                {
                  "id": "64",
                  "uri": "http://zero.webappsecurity.com/server-status",
                  "method": "GET",
                  "param": "",
                  "attack": "",
                  "evidence": "HTTP/1.1 200 OK",
                  "otherinfo": "apache_server_status"
                }
              ],
              "count": "1",
              "solution": "<p>Consider whether or not the component is actually required in production, if it isn't then disable it. If it is then ensure access to it requires appropriate authentication and authorization, or limit exposure to internal systems or specific source IPs, etc.</p>",
              "otherinfo": "<p>apache_server_status</p>",
              "reference": "<p>https://blog.hboeck.de/archives/892-Introducing-Snallygaster-a-Tool-to-Scan-for-Secrets-on-Web-Servers.html</p><p>https://httpd.apache.org/docs/current/mod/mod_status.html</p>",
              "cweid": "538",
              "wascid": "13",
              "sourceid": "566"
            },
            {
              "pluginid": "10020",
              "alertRef": "10020-1",
              "alert": "Missing Anti-clickjacking Header",
              "name": "Missing Anti-clickjacking Header",
              "riskcode": "2",
              "confidence": "2",
              "riskdesc": "Medium (Medium)",
              "desc": "<p>The response does not protect against 'ClickJacking' attacks. It should include either Content-Security-Policy with 'frame-ancestors' directive or X-Frame-Options.</p>",
              "instances": [
                {
                  "id": "0",
                  "uri": "http://zero.webappsecurity.com",
                  "method": "GET",
                  "param": "x-frame-options",
                  "attack": "",
                  "evidence": "",
                  "otherinfo": ""
                },
                {
                  "id": "13",
                  "uri": "http://zero.webappsecurity.com/",
                  "method": "GET",
                  "param": "x-frame-options",
                  "attack": "",
                  "evidence": "",
                  "otherinfo": ""
                },
                {
                  "id": "23",
                  "uri": "http://zero.webappsecurity.com/index.html",
                  "method": "GET",
                  "param": "x-frame-options",
                  "attack": "",
                  "evidence": "",
                  "otherinfo": ""
                },
                {
                  "id": "19",
                  "uri": "http://zero.webappsecurity.com/search.html?searchTerm=ZAP",
                  "method": "GET",
                  "param": "x-frame-options",
                  "attack": "",
                  "evidence": "",
                  "otherinfo": ""
                }
              ],
              "count": "4",
              "solution": "<p>Modern Web browsers support the Content-Security-Policy and X-Frame-Options HTTP headers. Ensure one of them is set on all web pages returned by your site/app.</p><p>If you expect the page to be framed only by pages on your server (e.g. it's part of a FRAMESET) then you'll want to use SAMEORIGIN, otherwise if you never expect the page to be framed, you should use DENY. Alternatively consider implementing Content Security Policy's \"frame-ancestors\" directive.</p>",
              "otherinfo": "",
              "reference": "<p>https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/X-Frame-Options</p>",
              "cweid": "1021",
              "wascid": "15",
              "sourceid": "1"
            },
            {
              "pluginid": "10003",
              "alertRef": "10003",
              "alert": "Vulnerable JS Library",
              "name": "Vulnerable JS Library",
              "riskcode": "2",
              "confidence": "2",
              "riskdesc": "Medium (Medium)",
              "desc": "<p>The identified library appears to be vulnerable.</p>",
              "instances": [
                {
                  "id": "48",
                  "uri": "http://zero.webappsecurity.com/resources/js/jquery-1.8.2.min.js",
                  "method": "GET",
                  "param": "",
                  "attack": "",
                  "evidence": "jquery-1.8.2.min.js",
                  "otherinfo": "The identified library jquery, version 1.8.2 is vulnerable.\nCVE-2020-11023\nCVE-2020-11022\nCVE-2015-9251\nCVE-2019-11358\nCVE-2020-7656\nCVE-2012-6708\nhttps://nvd.nist.gov/vuln/detail/CVE-2012-6708\nhttps://github.com/jquery/jquery/issues/2432\nhttp://research.insecurelabs.org/jquery/test/\nhttps://nvd.nist.gov/vuln/detail/CVE-2019-11358\nhttps://github.com/advisories/GHSA-rmxg-73gg-4p98\nhttps://bugs.jquery.com/ticket/11974\nhttps://github.com/jquery/jquery.com/issues/162\nhttps://nvd.nist.gov/vuln/detail/CVE-2020-7656\nhttp://blog.jquery.com/2016/01/08/jquery-2-2-and-1-12-released/\nhttp://bugs.jquery.com/ticket/11290\nhttps://research.insecurelabs.org/jquery/test/\nhttps://blog.jquery.com/2019/04/10/jquery-3-4-0-released/\nhttps://nvd.nist.gov/vuln/detail/CVE-2015-9251\nhttps://github.com/advisories/GHSA-q4m3-2j7h-f7xw\nhttps://github.com/jquery/jquery/commit/753d591aea698e57d6db58c9f722cd0808619b1b\nhttps://blog.jquery.com/2020/04/10/jquery-3-5-0-released/\n"
                }
              ],
              "count": "1",
              "solution": "<p>Upgrade to the latest version of the affected library.</p>",
              "otherinfo": "<p>The identified library jquery, version 1.8.2 is vulnerable.</p><p>CVE-2020-11023</p><p>CVE-2020-11022</p><p>CVE-2015-9251</p><p>CVE-2019-11358</p><p>CVE-2020-7656</p><p>CVE-2012-6708</p><p>https://nvd.nist.gov/vuln/detail/CVE-2012-6708</p><p>https://github.com/jquery/jquery/issues/2432</p><p>http://research.insecurelabs.org/jquery/test/</p><p>https://nvd.nist.gov/vuln/detail/CVE-2019-11358</p><p>https://github.com/advisories/GHSA-rmxg-73gg-4p98</p><p>https://bugs.jquery.com/ticket/11974</p><p>https://github.com/jquery/jquery.com/issues/162</p><p>https://nvd.nist.gov/vuln/detail/CVE-2020-7656</p><p>http://blog.jquery.com/2016/01/08/jquery-2-2-and-1-12-released/</p><p>http://bugs.jquery.com/ticket/11290</p><p>https://research.insecurelabs.org/jquery/test/</p><p>https://blog.jquery.com/2019/04/10/jquery-3-4-0-released/</p><p>https://nvd.nist.gov/vuln/detail/CVE-2015-9251</p><p>https://github.com/advisories/GHSA-q4m3-2j7h-f7xw</p><p>https://github.com/jquery/jquery/commit/753d591aea698e57d6db58c9f722cd0808619b1b</p><p>https://blog.jquery.com/2020/04/10/jquery-3-5-0-released/</p><p></p>",
              "reference": "<p>https://owasp.org/Top10/A06_2021-Vulnerable_and_Outdated_Components/</p>",
              "cweid": "1395",
              "wascid": "-1",
              "sourceid": "31"
            },
            {
              "pluginid": "10036",
              "alertRef": "10036",
              "alert": "Server Leaks Version Information via \"Server\" HTTP Response Header Field",
              "name": "Server Leaks Version Information via \"Server\" HTTP Response Header Field",
              "riskcode": "1",
              "confidence": "3",
              "riskdesc": "Low (High)",
              "desc": "<p>The web/application server is leaking version information via the \"Server\" HTTP response header. Access to such information may facilitate attackers identifying other vulnerabilities your web/application server is subject to.</p>",
              "instances": [
                {
                  "id": "4",
                  "uri": "http://zero.webappsecurity.com",
                  "method": "GET",
                  "param": "",
                  "attack": "",
                  "evidence": "Apache-Coyote/1.1",
                  "otherinfo": ""
                },
                {
                  "id": "35",
                  "uri": "http://zero.webappsecurity.com/",
                  "method": "GET",
                  "param": "",
                  "attack": "",
                  "evidence": "Apache-Coyote/1.1",
                  "otherinfo": ""
                },
                {
                  "id": "45",
                  "uri": "http://zero.webappsecurity.com/index.html",
                  "method": "GET",
                  "param": "",
                  "attack": "",
                  "evidence": "Apache-Coyote/1.1",
                  "otherinfo": ""
                },
                {
                  "id": "59",
                  "uri": "http://zero.webappsecurity.com/resources/css/bootstrap.min.css",
                  "method": "GET",
                  "param": "",
                  "attack": "",
                  "evidence": "Apache-Coyote/1.1",
                  "otherinfo": ""
                },
                {
                  "id": "25",
                  "uri": "http://zero.webappsecurity.com/resources/css/font-awesome.css",
                  "method": "GET",
                  "param": "",
                  "attack": "",
                  "evidence": "Apache-Coyote/1.1",
                  "otherinfo": ""
                },
                {
                  "id": "18",
                  "uri": "http://zero.webappsecurity.com/resources/css/main.css",
                  "method": "GET",
                  "param": "",
                  "attack": "",
                  "evidence": "Apache-Coyote/1.1",
                  "otherinfo": ""
                },
                {
                  "id": "49",
                  "uri": "http://zero.webappsecurity.com/resources/img/main_carousel_1.jpg",
                  "method": "GET",
                  "param": "",
                  "attack": "",
                  "evidence": "Apache-Coyote/1.1",
                  "otherinfo": ""
                },
                {
                  "id": "54",
                  "uri": "http://zero.webappsecurity.com/resources/img/main_carousel_2.jpg",
                  "method": "GET",
                  "param": "",
                  "attack": "",
                  "evidence": "Apache-Coyote/1.1",
                  "otherinfo": ""
                },
                {
                  "id": "53",
                  "uri": "http://zero.webappsecurity.com/resources/img/main_carousel_3.jpg",
                  "method": "GET",
                  "param": "",
                  "attack": "",
                  "evidence": "Apache-Coyote/1.1",
                  "otherinfo": ""
                },
                {
                  "id": "34",
                  "uri": "http://zero.webappsecurity.com/resources/js/bootstrap.min.js",
                  "method": "GET",
                  "param": "",
                  "attack": "",
                  "evidence": "Apache-Coyote/1.1",
                  "otherinfo": ""
                },
                {
                  "id": "61",
                  "uri": "http://zero.webappsecurity.com/resources/js/jquery-1.8.2.min.js",
                  "method": "GET",
                  "param": "",
                  "attack": "",
                  "evidence": "Apache-Coyote/1.1",
                  "otherinfo": ""
                },
                {
                  "id": "28",
                  "uri": "http://zero.webappsecurity.com/resources/js/placeholders.min.js",
                  "method": "GET",
                  "param": "",
                  "attack": "",
                  "evidence": "Apache-Coyote/1.1",
                  "otherinfo": ""
                },
                {
                  "id": "11",
                  "uri": "http://zero.webappsecurity.com/robots.txt",
                  "method": "GET",
                  "param": "",
                  "attack": "",
                  "evidence": "Apache-Coyote/1.1",
                  "otherinfo": ""
                },
                {
                  "id": "42",
                  "uri": "http://zero.webappsecurity.com/search.html?searchTerm=ZAP",
                  "method": "GET",
                  "param": "",
                  "attack": "",
                  "evidence": "Apache-Coyote/1.1",
                  "otherinfo": ""
                },
                {
                  "id": "12",
                  "uri": "http://zero.webappsecurity.com/sitemap.xml",
                  "method": "GET",
                  "param": "",
                  "attack": "",
                  "evidence": "Apache-Coyote/1.1",
                  "otherinfo": ""
                }
              ],
              "count": "15",
              "solution": "<p>Ensure that your web server, application server, load balancer, etc. is configured to suppress the \"Server\" header or provide generic details.</p>",
              "otherinfo": "",
              "reference": "<p>https://httpd.apache.org/docs/current/mod/core.html#servertokens</p><p>https://learn.microsoft.com/en-us/previous-versions/msp-n-p/ff648552(v=pandp.10)</p><p>https://www.troyhunt.com/shhh-dont-let-your-response-headers/</p>",
              "cweid": "497",
              "wascid": "13",
              "sourceid": "1"
            },
            {
              "pluginid": "10021",
              "alertRef": "10021",
              "alert": "X-Content-Type-Options Header Missing",
              "name": "X-Content-Type-Options Header Missing",
              "riskcode": "1",
              "confidence": "2",
              "riskdesc": "Low (Medium)",
              "desc": "<p>The Anti-MIME-Sniffing header X-Content-Type-Options was not set to 'nosniff'. This allows older versions of Internet Explorer and Chrome to perform MIME-sniffing on the response body, potentially causing the response body to be interpreted and displayed as a content type other than the declared content type. Current (early 2014) and legacy versions of Firefox will use the declared content type (if one is set), rather than performing MIME-sniffing.</p>",
              "instances": [
                {
                  "id": "5",
                  "uri": "http://zero.webappsecurity.com",
                  "method": "GET",
                  "param": "x-content-type-options",
                  "attack": "",
                  "evidence": "",
                  "otherinfo": "This issue still applies to error type pages (401, 403, 500, etc.) as those pages are often still affected by injection issues, in which case there is still concern for browsers sniffing pages away from their actual content type.\nAt \"High\" threshold this scan rule will not alert on client or server error responses."
                },
                {
                  "id": "36",
                  "uri": "http://zero.webappsecurity.com/",
                  "method": "GET",
                  "param": "x-content-type-options",
                  "attack": "",
                  "evidence": "",
                  "otherinfo": "This issue still applies to error type pages (401, 403, 500, etc.) as those pages are often still affected by injection issues, in which case there is still concern for browsers sniffing pages away from their actual content type.\nAt \"High\" threshold this scan rule will not alert on client or server error responses."
                },
                {
                  "id": "46",
                  "uri": "http://zero.webappsecurity.com/index.html",
                  "method": "GET",
                  "param": "x-content-type-options",
                  "attack": "",
                  "evidence": "",
                  "otherinfo": "This issue still applies to error type pages (401, 403, 500, etc.) as those pages are often still affected by injection issues, in which case there is still concern for browsers sniffing pages away from their actual content type.\nAt \"High\" threshold this scan rule will not alert on client or server error responses."
                },
                {
                  "id": "62",
                  "uri": "http://zero.webappsecurity.com/resources/css/bootstrap.min.css",
                  "method": "GET",
                  "param": "x-content-type-options",
                  "attack": "",
                  "evidence": "",
                  "otherinfo": "This issue still applies to error type pages (401, 403, 500, etc.) as those pages are often still affected by injection issues, in which case there is still concern for browsers sniffing pages away from their actual content type.\nAt \"High\" threshold this scan rule will not alert on client or server error responses."
                },
                {
                  "id": "30",
                  "uri": "http://zero.webappsecurity.com/resources/css/font-awesome.css",
                  "method": "GET",
                  "param": "x-content-type-options",
                  "attack": "",
                  "evidence": "",
                  "otherinfo": "This issue still applies to error type pages (401, 403, 500, etc.) as those pages are often still affected by injection issues, in which case there is still concern for browsers sniffing pages away from their actual content type.\nAt \"High\" threshold this scan rule will not alert on client or server error responses."
                },
                {
                  "id": "22",
                  "uri": "http://zero.webappsecurity.com/resources/css/main.css",
                  "method": "GET",
                  "param": "x-content-type-options",
                  "attack": "",
                  "evidence": "",
                  "otherinfo": "This issue still applies to error type pages (401, 403, 500, etc.) as those pages are often still affected by injection issues, in which case there is still concern for browsers sniffing pages away from their actual content type.\nAt \"High\" threshold this scan rule will not alert on client or server error responses."
                },
                {
                  "id": "56",
                  "uri": "http://zero.webappsecurity.com/resources/img/main_carousel_1.jpg",
                  "method": "GET",
                  "param": "x-content-type-options",
                  "attack": "",
                  "evidence": "",
                  "otherinfo": "This issue still applies to error type pages (401, 403, 500, etc.) as those pages are often still affected by injection issues, in which case there is still concern for browsers sniffing pages away from their actual content type.\nAt \"High\" threshold this scan rule will not alert on client or server error responses."
                },
                {
                  "id": "58",
                  "uri": "http://zero.webappsecurity.com/resources/img/main_carousel_2.jpg",
                  "method": "GET",
                  "param": "x-content-type-options",
                  "attack": "",
                  "evidence": "",
                  "otherinfo": "This issue still applies to error type pages (401, 403, 500, etc.) as those pages are often still affected by injection issues, in which case there is still concern for browsers sniffing pages away from their actual content type.\nAt \"High\" threshold this scan rule will not alert on client or server error responses."
                },
                {
                  "id": "57",
                  "uri": "http://zero.webappsecurity.com/resources/img/main_carousel_3.jpg",
                  "method": "GET",
                  "param": "x-content-type-options",
                  "attack": "",
                  "evidence": "",
                  "otherinfo": "This issue still applies to error type pages (401, 403, 500, etc.) as those pages are often still affected by injection issues, in which case there is still concern for browsers sniffing pages away from their actual content type.\nAt \"High\" threshold this scan rule will not alert on client or server error responses."
                },
                {
                  "id": "37",
                  "uri": "http://zero.webappsecurity.com/resources/js/bootstrap.min.js",
                  "method": "GET",
                  "param": "x-content-type-options",
                  "attack": "",
                  "evidence": "",
                  "otherinfo": "This issue still applies to error type pages (401, 403, 500, etc.) as those pages are often still affected by injection issues, in which case there is still concern for browsers sniffing pages away from their actual content type.\nAt \"High\" threshold this scan rule will not alert on client or server error responses."
                },
                {
                  "id": "63",
                  "uri": "http://zero.webappsecurity.com/resources/js/jquery-1.8.2.min.js",
                  "method": "GET",
                  "param": "x-content-type-options",
                  "attack": "",
                  "evidence": "",
                  "otherinfo": "This issue still applies to error type pages (401, 403, 500, etc.) as those pages are often still affected by injection issues, in which case there is still concern for browsers sniffing pages away from their actual content type.\nAt \"High\" threshold this scan rule will not alert on client or server error responses."
                },
                {
                  "id": "31",
                  "uri": "http://zero.webappsecurity.com/resources/js/placeholders.min.js",
                  "method": "GET",
                  "param": "x-content-type-options",
                  "attack": "",
                  "evidence": "",
                  "otherinfo": "This issue still applies to error type pages (401, 403, 500, etc.) as those pages are often still affected by injection issues, in which case there is still concern for browsers sniffing pages away from their actual content type.\nAt \"High\" threshold this scan rule will not alert on client or server error responses."
                },
                {
                  "id": "44",
                  "uri": "http://zero.webappsecurity.com/search.html?searchTerm=ZAP",
                  "method": "GET",
                  "param": "x-content-type-options",
                  "attack": "",
                  "evidence": "",
                  "otherinfo": "This issue still applies to error type pages (401, 403, 500, etc.) as those pages are often still affected by injection issues, in which case there is still concern for browsers sniffing pages away from their actual content type.\nAt \"High\" threshold this scan rule will not alert on client or server error responses."
                }
              ],
              "count": "13",
              "solution": "<p>Ensure that the application/web server sets the Content-Type header appropriately, and that it sets the X-Content-Type-Options header to 'nosniff' for all web pages.</p><p>If possible, ensure that the end user uses a standards-compliant and modern web browser that does not perform MIME-sniffing at all, or that can be directed by the web application/web server to not perform MIME-sniffing.</p>",
              "otherinfo": "<p>This issue still applies to error type pages (401, 403, 500, etc.) as those pages are often still affected by injection issues, in which case there is still concern for browsers sniffing pages away from their actual content type.</p><p>At \"High\" threshold this scan rule will not alert on client or server error responses.</p>",
              "reference": "<p>https://learn.microsoft.com/en-us/previous-versions/windows/internet-explorer/ie-developer/compatibility/gg622941(v=vs.85)</p><p>https://owasp.org/www-community/Security_Headers</p>",
              "cweid": "693",
              "wascid": "15",
              "sourceid": "1"
            },
            {
              "pluginid": "10027",
              "alertRef": "10027",
              "alert": "Information Disclosure - Suspicious Comments",
              "name": "Information Disclosure - Suspicious Comments",
              "riskcode": "0",
              "confidence": "1",
              "riskdesc": "Informational (Low)",
              "desc": "<p>The response appears to contain suspicious comments which may help an attacker.</p>",
              "instances": [
                {
                  "id": "60",
                  "uri": "http://zero.webappsecurity.com/resources/js/jquery-1.8.2.min.js",
                  "method": "GET",
                  "param": "",
                  "attack": "",
                  "evidence": "username",
                  "otherinfo": "The following pattern was used: \\bUSERNAME\\b and was detected in likely comment: \"//,cq=/\\?/,cr=/<script\\b[^<]*(?:(?!<\\/script>)<[^<]*)*<\\/script>/gi,cs=/([?&])_=[^&]*/,ct=/^([\\w\\+\\.\\-]+:)(?:\\/\\/([^\\/?#:]*)(?::\", see evidence field for the suspicious comment/snippet."
                }
              ],
              "count": "1",
              "solution": "<p>Remove all comments that return information that may help an attacker and fix any underlying problems they refer to.</p>",
              "otherinfo": "<p>The following pattern was used: \\bUSERNAME\\b and was detected in likely comment: \"//,cq=/\\?/,cr=/<script\\b[^<]*(?:(?!<\\/script>)<[^<]*)*<\\/script>/gi,cs=/([?&])_=[^&]*/,ct=/^([\\w\\+\\.\\-]+:)(?:\\/\\/([^\\/?#:]*)(?::\", see evidence field for the suspicious comment/snippet.</p>",
              "reference": "",
              "cweid": "615",
              "wascid": "13",
              "sourceid": "31"
            },
            {
              "pluginid": "10109",
              "alertRef": "10109",
              "alert": "Modern Web Application",
              "name": "Modern Web Application",
              "riskcode": "0",
              "confidence": "2",
              "riskdesc": "Informational (Medium)",
              "desc": "<p>The application appears to be a modern web application. If you need to explore it automatically then the Ajax Spider may well be more effective than the standard one.</p>",
              "instances": [
                {
                  "id": "3",
                  "uri": "http://zero.webappsecurity.com",
                  "method": "GET",
                  "param": "",
                  "attack": "",
                  "evidence": "<a id=\"online-banking\" class=\"btn btn-small btn-info\">More Services</a>",
                  "otherinfo": "Links have been found that do not have traditional href attributes, which is an indication that this is a modern web application."
                },
                {
                  "id": "33",
                  "uri": "http://zero.webappsecurity.com/",
                  "method": "GET",
                  "param": "",
                  "attack": "",
                  "evidence": "<a id=\"online-banking\" class=\"btn btn-small btn-info\">More Services</a>",
                  "otherinfo": "Links have been found that do not have traditional href attributes, which is an indication that this is a modern web application."
                },
                {
                  "id": "43",
                  "uri": "http://zero.webappsecurity.com/index.html",
                  "method": "GET",
                  "param": "",
                  "attack": "",
                  "evidence": "<a id=\"online-banking\" class=\"btn btn-small btn-info\">More Services</a>",
                  "otherinfo": "Links have been found that do not have traditional href attributes, which is an indication that this is a modern web application."
                }
              ],
              "count": "3",
              "solution": "<p>This is an informational alert and so no changes are required.</p>",
              "otherinfo": "<p>Links have been found that do not have traditional href attributes, which is an indication that this is a modern web application.</p>",
              "reference": "",
              "cweid": "-1",
              "wascid": "-1",
              "sourceid": "1"
            },
            {
              "pluginid": "10104",
              "alertRef": "10104",
              "alert": "User Agent Fuzzer",
              "name": "User Agent Fuzzer",
              "riskcode": "0",
              "confidence": "2",
              "riskdesc": "Informational (Medium)",
              "desc": "<p>Check for differences in response based on fuzzed User Agent (eg. mobile sites, access as a Search Engine Crawler). Compares the response statuscode and the hashcode of the response body with the original response.</p>",
              "instances": [
                {
                  "id": "72",
                  "uri": "http://zero.webappsecurity.com/resources",
                  "method": "GET",
                  "param": "Header User-Agent",
                  "attack": "Mozilla/4.0 (compatible; MSIE 6.0; Windows NT 5.1)",
                  "evidence": "",
                  "otherinfo": ""
                },
                {
                  "id": "68",
                  "uri": "http://zero.webappsecurity.com/resources",
                  "method": "GET",
                  "param": "Header User-Agent",
                  "attack": "Mozilla/4.0 (compatible; MSIE 7.0; Windows NT 6.0)",
                  "evidence": "",
                  "otherinfo": ""
                },
                {
                  "id": "65",
                  "uri": "http://zero.webappsecurity.com/resources",
                  "method": "GET",
                  "param": "Header User-Agent",
                  "attack": "Mozilla/4.0 (compatible; MSIE 8.0; Windows NT 6.1)",
                  "evidence": "",
                  "otherinfo": ""
                },
                {
                  "id": "77",
                  "uri": "http://zero.webappsecurity.com/resources",
                  "method": "GET",
                  "param": "Header User-Agent",
                  "attack": "Mozilla/5.0 (Windows NT 10.0; Trident/7.0; rv:11.0) like Gecko",
                  "evidence": "",
                  "otherinfo": ""
                },
                {
                  "id": "81",
                  "uri": "http://zero.webappsecurity.com/resources",
                  "method": "GET",
                  "param": "Header User-Agent",
                  "attack": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/75.0.3739.0 Safari/537.36 Edg/75.0.109.0",
                  "evidence": "",
                  "otherinfo": ""
                },
                {
                  "id": "109",
                  "uri": "http://zero.webappsecurity.com/resources",
                  "method": "GET",
                  "param": "Header User-Agent",
                  "attack": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/91.0.4472.124 Safari/537.36",
                  "evidence": "",
                  "otherinfo": ""
                },
                {
                  "id": "105",
                  "uri": "http://zero.webappsecurity.com/resources",
                  "method": "GET",
                  "param": "Header User-Agent",
                  "attack": "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:93.0) Gecko/20100101 Firefox/91.0",
                  "evidence": "",
                  "otherinfo": ""
                },
                {
                  "id": "84",
                  "uri": "http://zero.webappsecurity.com/resources",
                  "method": "GET",
                  "param": "Header User-Agent",
                  "attack": "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)",
                  "evidence": "",
                  "otherinfo": ""
                },
                {
                  "id": "93",
                  "uri": "http://zero.webappsecurity.com/resources",
                  "method": "GET",
                  "param": "Header User-Agent",
                  "attack": "Mozilla/5.0 (compatible; Yahoo! Slurp; http://help.yahoo.com/help/us/ysearch/slurp)",
                  "evidence": "",
                  "otherinfo": ""
                },
                {
                  "id": "101",
                  "uri": "http://zero.webappsecurity.com/resources",
                  "method": "GET",
                  "param": "Header User-Agent",
                  "attack": "Mozilla/5.0 (iPhone; CPU iPhone OS 8_0_2 like Mac OS X) AppleWebKit/600.1.4 (KHTML, like Gecko) Version/8.0 Mobile/12A366 Safari/600.1.4",
                  "evidence": "",
                  "otherinfo": ""
                },
                {
                  "id": "97",
                  "uri": "http://zero.webappsecurity.com/resources",
                  "method": "GET",
                  "param": "Header User-Agent",
                  "attack": "Mozilla/5.0 (iPhone; U; CPU iPhone OS 3_0 like Mac OS X; en-us) AppleWebKit/528.18 (KHTML, like Gecko) Version/4.0 Mobile/7A341 Safari/528.16",
                  "evidence": "",
                  "otherinfo": ""
                },
                {
                  "id": "89",
                  "uri": "http://zero.webappsecurity.com/resources",
                  "method": "GET",
                  "param": "Header User-Agent",
                  "attack": "msnbot/1.1 (+http://search.msn.com/msnbot.htm)",
                  "evidence": "",
                  "otherinfo": ""
                },
                {
                  "id": "73",
                  "uri": "http://zero.webappsecurity.com/resources/css",
                  "method": "GET",
                  "param": "Header User-Agent",
                  "attack": "Mozilla/4.0 (compatible; MSIE 6.0; Windows NT 5.1)",
                  "evidence": "",
                  "otherinfo": ""
                },
                {
                  "id": "70",
                  "uri": "http://zero.webappsecurity.com/resources/css",
                  "method": "GET",
                  "param": "Header User-Agent",
                  "attack": "Mozilla/4.0 (compatible; MSIE 7.0; Windows NT 6.0)",
                  "evidence": "",
                  "otherinfo": ""
                },
                {
                  "id": "66",
                  "uri": "http://zero.webappsecurity.com/resources/css",
                  "method": "GET",
                  "param": "Header User-Agent",
                  "attack": "Mozilla/4.0 (compatible; MSIE 8.0; Windows NT 6.1)",
                  "evidence": "",
                  "otherinfo": ""
                },
                {
                  "id": "78",
                  "uri": "http://zero.webappsecurity.com/resources/css",
                  "method": "GET",
                  "param": "Header User-Agent",
                  "attack": "Mozilla/5.0 (Windows NT 10.0; Trident/7.0; rv:11.0) like Gecko",
                  "evidence": "",
                  "otherinfo": ""
                },
                {
                  "id": "82",
                  "uri": "http://zero.webappsecurity.com/resources/css",
                  "method": "GET",
                  "param": "Header User-Agent",
                  "attack": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/75.0.3739.0 Safari/537.36 Edg/75.0.109.0",
                  "evidence": "",
                  "otherinfo": ""
                },
                {
                  "id": "111",
                  "uri": "http://zero.webappsecurity.com/resources/css",
                  "method": "GET",
                  "param": "Header User-Agent",
                  "attack": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/91.0.4472.124 Safari/537.36",
                  "evidence": "",
                  "otherinfo": ""
                },
                {
                  "id": "106",
                  "uri": "http://zero.webappsecurity.com/resources/css",
                  "method": "GET",
                  "param": "Header User-Agent",
                  "attack": "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:93.0) Gecko/20100101 Firefox/91.0",
                  "evidence": "",
                  "otherinfo": ""
                },
                {
                  "id": "86",
                  "uri": "http://zero.webappsecurity.com/resources/css",
                  "method": "GET",
                  "param": "Header User-Agent",
                  "attack": "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)",
                  "evidence": "",
                  "otherinfo": ""
                },
                {
                  "id": "94",
                  "uri": "http://zero.webappsecurity.com/resources/css",
                  "method": "GET",
                  "param": "Header User-Agent",
                  "attack": "Mozilla/5.0 (compatible; Yahoo! Slurp; http://help.yahoo.com/help/us/ysearch/slurp)",
                  "evidence": "",
                  "otherinfo": ""
                },
                {
                  "id": "102",
                  "uri": "http://zero.webappsecurity.com/resources/css",
                  "method": "GET",
                  "param": "Header User-Agent",
                  "attack": "Mozilla/5.0 (iPhone; CPU iPhone OS 8_0_2 like Mac OS X) AppleWebKit/600.1.4 (KHTML, like Gecko) Version/8.0 Mobile/12A366 Safari/600.1.4",
                  "evidence": "",
                  "otherinfo": ""
                },
                {
                  "id": "98",
                  "uri": "http://zero.webappsecurity.com/resources/css",
                  "method": "GET",
                  "param": "Header User-Agent",
                  "attack": "Mozilla/5.0 (iPhone; U; CPU iPhone OS 3_0 like Mac OS X; en-us) AppleWebKit/528.18 (KHTML, like Gecko) Version/4.0 Mobile/7A341 Safari/528.16",
                  "evidence": "",
                  "otherinfo": ""
                },
                {
                  "id": "90",
                  "uri": "http://zero.webappsecurity.com/resources/css",
                  "method": "GET",
                  "param": "Header User-Agent",
                  "attack": "msnbot/1.1 (+http://search.msn.com/msnbot.htm)",
                  "evidence": "",
                  "otherinfo": ""
                },
                {
                  "id": "75",
                  "uri": "http://zero.webappsecurity.com/resources/img",
                  "method": "GET",
                  "param": "Header User-Agent",
                  "attack": "Mozilla/4.0 (compatible; MSIE 6.0; Windows NT 5.1)",
                  "evidence": "",
                  "otherinfo": ""
                },
                {
                  "id": "71",
                  "uri": "http://zero.webappsecurity.com/resources/img",
                  "method": "GET",
                  "param": "Header User-Agent",
                  "attack": "Mozilla/4.0 (compatible; MSIE 7.0; Windows NT 6.0)",
                  "evidence": "",
                  "otherinfo": ""
                },
                {
                  "id": "67",
                  "uri": "http://zero.webappsecurity.com/resources/img",
                  "method": "GET",
                  "param": "Header User-Agent",
                  "attack": "Mozilla/4.0 (compatible; MSIE 8.0; Windows NT 6.1)",
                  "evidence": "",
                  "otherinfo": ""
                },
                {
                  "id": "80",
                  "uri": "http://zero.webappsecurity.com/resources/img",
                  "method": "GET",
                  "param": "Header User-Agent",
                  "attack": "Mozilla/5.0 (Windows NT 10.0; Trident/7.0; rv:11.0) like Gecko",
                  "evidence": "",
                  "otherinfo": ""
                },
                {
                  "id": "85",
                  "uri": "http://zero.webappsecurity.com/resources/img",
                  "method": "GET",
                  "param": "Header User-Agent",
                  "attack": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/75.0.3739.0 Safari/537.36 Edg/75.0.109.0",
                  "evidence": "",
                  "otherinfo": ""
                },
                {
                  "id": "112",
                  "uri": "http://zero.webappsecurity.com/resources/img",
                  "method": "GET",
                  "param": "Header User-Agent",
                  "attack": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/91.0.4472.124 Safari/537.36",
                  "evidence": "",
                  "otherinfo": ""
                },
                {
                  "id": "107",
                  "uri": "http://zero.webappsecurity.com/resources/img",
                  "method": "GET",
                  "param": "Header User-Agent",
                  "attack": "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:93.0) Gecko/20100101 Firefox/91.0",
                  "evidence": "",
                  "otherinfo": ""
                },
                {
                  "id": "88",
                  "uri": "http://zero.webappsecurity.com/resources/img",
                  "method": "GET",
                  "param": "Header User-Agent",
                  "attack": "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)",
                  "evidence": "",
                  "otherinfo": ""
                },
                {
                  "id": "96",
                  "uri": "http://zero.webappsecurity.com/resources/img",
                  "method": "GET",
                  "param": "Header User-Agent",
                  "attack": "Mozilla/5.0 (compatible; Yahoo! Slurp; http://help.yahoo.com/help/us/ysearch/slurp)",
                  "evidence": "",
                  "otherinfo": ""
                },
                {
                  "id": "103",
                  "uri": "http://zero.webappsecurity.com/resources/img",
                  "method": "GET",
                  "param": "Header User-Agent",
                  "attack": "Mozilla/5.0 (iPhone; CPU iPhone OS 8_0_2 like Mac OS X) AppleWebKit/600.1.4 (KHTML, like Gecko) Version/8.0 Mobile/12A366 Safari/600.1.4",
                  "evidence": "",
                  "otherinfo": ""
                },
                {
                  "id": "100",
                  "uri": "http://zero.webappsecurity.com/resources/img",
                  "method": "GET",
                  "param": "Header User-Agent",
                  "attack": "Mozilla/5.0 (iPhone; U; CPU iPhone OS 3_0 like Mac OS X; en-us) AppleWebKit/528.18 (KHTML, like Gecko) Version/4.0 Mobile/7A341 Safari/528.16",
                  "evidence": "",
                  "otherinfo": ""
                },
                {
                  "id": "92",
                  "uri": "http://zero.webappsecurity.com/resources/img",
                  "method": "GET",
                  "param": "Header User-Agent",
                  "attack": "msnbot/1.1 (+http://search.msn.com/msnbot.htm)",
                  "evidence": "",
                  "otherinfo": ""
                },
                {
                  "id": "76",
                  "uri": "http://zero.webappsecurity.com/resources/js",
                  "method": "GET",
                  "param": "Header User-Agent",
                  "attack": "Mozilla/4.0 (compatible; MSIE 6.0; Windows NT 5.1)",
                  "evidence": "",
                  "otherinfo": ""
                },
                {
                  "id": "74",
                  "uri": "http://zero.webappsecurity.com/resources/js",
                  "method": "GET",
                  "param": "Header User-Agent",
                  "attack": "Mozilla/4.0 (compatible; MSIE 7.0; Windows NT 6.0)",
                  "evidence": "",
                  "otherinfo": ""
                },
                {
                  "id": "69",
                  "uri": "http://zero.webappsecurity.com/resources/js",
                  "method": "GET",
                  "param": "Header User-Agent",
                  "attack": "Mozilla/4.0 (compatible; MSIE 8.0; Windows NT 6.1)",
                  "evidence": "",
                  "otherinfo": ""
                },
                {
                  "id": "79",
                  "uri": "http://zero.webappsecurity.com/resources/js",
                  "method": "GET",
                  "param": "Header User-Agent",
                  "attack": "Mozilla/5.0 (Windows NT 10.0; Trident/7.0; rv:11.0) like Gecko",
                  "evidence": "",
                  "otherinfo": ""
                },
                {
                  "id": "83",
                  "uri": "http://zero.webappsecurity.com/resources/js",
                  "method": "GET",
                  "param": "Header User-Agent",
                  "attack": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/75.0.3739.0 Safari/537.36 Edg/75.0.109.0",
                  "evidence": "",
                  "otherinfo": ""
                },
                {
                  "id": "110",
                  "uri": "http://zero.webappsecurity.com/resources/js",
                  "method": "GET",
                  "param": "Header User-Agent",
                  "attack": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/91.0.4472.124 Safari/537.36",
                  "evidence": "",
                  "otherinfo": ""
                },
                {
                  "id": "108",
                  "uri": "http://zero.webappsecurity.com/resources/js",
                  "method": "GET",
                  "param": "Header User-Agent",
                  "attack": "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:93.0) Gecko/20100101 Firefox/91.0",
                  "evidence": "",
                  "otherinfo": ""
                },
                {
                  "id": "87",
                  "uri": "http://zero.webappsecurity.com/resources/js",
                  "method": "GET",
                  "param": "Header User-Agent",
                  "attack": "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)",
                  "evidence": "",
                  "otherinfo": ""
                },
                {
                  "id": "95",
                  "uri": "http://zero.webappsecurity.com/resources/js",
                  "method": "GET",
                  "param": "Header User-Agent",
                  "attack": "Mozilla/5.0 (compatible; Yahoo! Slurp; http://help.yahoo.com/help/us/ysearch/slurp)",
                  "evidence": "",
                  "otherinfo": ""
                },
                {
                  "id": "104",
                  "uri": "http://zero.webappsecurity.com/resources/js",
                  "method": "GET",
                  "param": "Header User-Agent",
                  "attack": "Mozilla/5.0 (iPhone; CPU iPhone OS 8_0_2 like Mac OS X) AppleWebKit/600.1.4 (KHTML, like Gecko) Version/8.0 Mobile/12A366 Safari/600.1.4",
                  "evidence": "",
                  "otherinfo": ""
                },
                {
                  "id": "99",
                  "uri": "http://zero.webappsecurity.com/resources/js",
                  "method": "GET",
                  "param": "Header User-Agent",
                  "attack": "Mozilla/5.0 (iPhone; U; CPU iPhone OS 3_0 like Mac OS X; en-us) AppleWebKit/528.18 (KHTML, like Gecko) Version/4.0 Mobile/7A341 Safari/528.16",
                  "evidence": "",
                  "otherinfo": ""
                },
                {
                  "id": "91",
                  "uri": "http://zero.webappsecurity.com/resources/js",
                  "method": "GET",
                  "param": "Header User-Agent",
                  "attack": "msnbot/1.1 (+http://search.msn.com/msnbot.htm)",
                  "evidence": "",
                  "otherinfo": ""
                }
              ],
              "count": "48",
              "solution": "",
              "otherinfo": "",
              "reference": "<p>https://owasp.org/wstg</p>",
              "cweid": "0",
              "wascid": "0",
              "sourceid": "659"
            }
          ]
        }
      ],
      "sequences": []
    },
    "cms_detect": "None\n"
  }
}

@Component({
  selector: 'app-dast',
  standalone: true,
  imports: [CommonModule],
  templateUrl: './dast.component.html',
})
export class DASTComponent {
  results = (dummyData && dummyData.results && dummyData.results.zap && dummyData.results.zap.site && dummyData.results.zap.site[0] && dummyData.results.zap.site[0].alerts) || [];
  displayedAlerts = this.results.slice(0, 12);
}
