import { Component } from '@angular/core';
import { CommonModule } from '@angular/common';

// Dummy data for now (replace with API call later)
const dummyData = {
  "results": {
    "zap": {
      "site": [
        {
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
                  "uri": "http://zero.webappsecurity.com/",
                  "method": "GET",
                  "param": "",
                  "attack": "",
                  "evidence": "",
                  "otherinfo": ""
                },
                {
                  "id": "23",
                  "uri": "http://zero.webappsecurity.com/index.html",
                  "method": "GET",
                  "param": "",
                  "attack": "",
                  "evidence": "",
                  "otherinfo": ""
                },
                {
                  "id": "9",
                  "uri": "http://zero.webappsecurity.com/robots.txt",
                  "method": "GET",
                  "param": "",
                  "attack": "",
                  "evidence": "",
                  "otherinfo": ""
                },
                {
                  "id": "37",
                  "uri": "http://zero.webappsecurity.com/search.html?searchTerm=ZAP",
                  "method": "GET",
                  "param": "",
                  "attack": "",
                  "evidence": "",
                  "otherinfo": ""
                },
                {
                  "id": "6",
                  "uri": "http://zero.webappsecurity.com/sitemap.xml",
                  "method": "GET",
                  "param": "",
                  "attack": "",
                  "evidence": "",
                  "otherinfo": ""
                }
              ],
              "count": "5",
              "solution": "<p>Ensure that your web server, application server, load balancer, etc. is configured to set the Content-Security-Policy header.</p>",
              "otherinfo": "",
              "reference": "<p>https://developer.mozilla.org/en-US/docs/Web/Security/CSP/Introducing_Content_Security_Policy</p><p>https://cheatsheetseries.owasp.org/cheatsheets/Content_Security_Policy_Cheat_Sheet.html</p><p>https://www.w3.org/TR/CSP/</p><p>https://w3c.github.io/webappsec-csp/</p><p>https://web.dev/articles/csp</p><p>https://caniuse.com/#feat=contentsecuritypolicy</p><p>https://content-security-policy.com/</p>",
              "cweid": "693",
              "wascid": "15",
              "sourceid": "1"
            },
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
                  "uri": "http://zero.webappsecurity.com/",
                  "method": "GET",
                  "param": "",
                  "attack": "",
                  "evidence": "",
                  "otherinfo": ""
                },
                {
                  "id": "23",
                  "uri": "http://zero.webappsecurity.com/index.html",
                  "method": "GET",
                  "param": "",
                  "attack": "",
                  "evidence": "",
                  "otherinfo": ""
                },
                {
                  "id": "9",
                  "uri": "http://zero.webappsecurity.com/robots.txt",
                  "method": "GET",
                  "param": "",
                  "attack": "",
                  "evidence": "",
                  "otherinfo": ""
                },
                {
                  "id": "37",
                  "uri": "http://zero.webappsecurity.com/search.html?searchTerm=ZAP",
                  "method": "GET",
                  "param": "",
                  "attack": "",
                  "evidence": "",
                  "otherinfo": ""
                },
                {
                  "id": "6",
                  "uri": "http://zero.webappsecurity.com/sitemap.xml",
                  "method": "GET",
                  "param": "",
                  "attack": "",
                  "evidence": "",
                  "otherinfo": ""
                }
              ],
              "count": "5",
              "solution": "<p>Ensure that your web server, application server, load balancer, etc. is configured to set the Content-Security-Policy header.</p>",
              "otherinfo": "",
              "reference": "<p>https://developer.mozilla.org/en-US/docs/Web/Security/CSP/Introducing_Content_Security_Policy</p><p>https://cheatsheetseries.owasp.org/cheatsheets/Content_Security_Policy_Cheat_Sheet.html</p><p>https://www.w3.org/TR/CSP/</p><p>https://w3c.github.io/webappsec-csp/</p><p>https://web.dev/articles/csp</p><p>https://caniuse.com/#feat=contentsecuritypolicy</p><p>https://content-security-policy.com/</p>",
              "cweid": "693",
              "wascid": "15",
              "sourceid": "1"
            }
            // ...add more alerts as needed for demo
          ]
        }
      ]
    }
  }
};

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
