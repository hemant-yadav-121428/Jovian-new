import { Component, OnInit } from '@angular/core';
import { CommonModule } from '@angular/common';
import { FormsModule } from '@angular/forms';
// import { HttpClient } from '@angular/common/http';

export interface Vulnerability {
  source: string;
  name: string;
  severity: string;
  cwes: string[];
  description: string;
  references?: { url: string; name?: string }[];
  vulnerableSoftware?: { software: { versionEndExcluding?: string } }[];

}

export interface VulnerabilityRow {
  fileName: string;
  filePath: string;
  sha1?: string;
  sha256?: string;
  vulnerability: string;
  severity: string;
  cwes: string;
  description: string;
  references?: { url: string; name: string }[];
  status: string;
  comment: string;
  remediation: string;
  originalVulnerability: Vulnerability;
}

@Component({
  selector: 'app-sca',
  standalone: true,
  imports: [CommonModule, FormsModule],
  templateUrl: './sca.component.html',
})
export class SCAComponent implements OnInit {
  scaReport = {
    "reportSchema": "1.1",
    "scanInfo": {
      "engineVersion": "12.1.3",
      "dataSource": [
        {
          "name": "NVD API Last Checked",
          "timestamp": "2025-07-22T13:04:12Z"
        },
        {
          "name": "NVD API Last Modified",
          "timestamp": "2025-07-22T12:28:22Z"
        }
      ]
    },
    "projectInfo": {
      "name": "",
      "reportDate": "2025-07-22T13:04:26.686021291Z",
      "credits": {
        "NVD": "This product uses the NVD API but is not endorsed or certified by the NVD. This report contains data retrieved from the National Vulnerability Database: https://nvd.nist.gov",
        "CISA": "This report may contain data retrieved from the CISA Known Exploited Vulnerability Catalog: https://www.cisa.gov/known-exploited-vulnerabilities-catalog",
        "NPM": "This report may contain data retrieved from the Github Advisory Database (via NPM Audit API): https://github.com/advisories/",
        "RETIREJS": "This report may contain data retrieved from the RetireJS community: https://retirejs.github.io/retire.js/",
        "OSSINDEX": "This report may contain data retrieved from the Sonatype OSS Index: https://ossindex.sonatype.org"
      }
    },
    "dependencies": [
      {
        "isVirtual": false,
        "fileName": "512a8e01-3268-4dbb-a7dc-df9a971abde4_Vulnerable-Dependencies.csproj",
        "filePath": "/src/512a8e01-3268-4dbb-a7dc-df9a971abde4_Vulnerable-Dependencies.csproj",
        "md5": "cb508d05c0058303486ab55beb3a7add",
        "sha1": "e8c46e9640e6b7bcaddc05f86392cf58b3af25a4",
        "sha256": "30a4e20e122d733d300fd5f2124bc9da1cf5a014fbf3d422dc937c50d798279c",
        "evidenceCollected": {
          "vendorEvidence": [
            {
              "type": "vendor",
              "confidence": "HIGH",
              "source": "file",
              "name": "name",
              "value": "512a8e01-3268-4dbb-a7dc-df9a971abde4_Vulnerable-Dependencies"
            }
          ],
          "productEvidence": [
            {
              "type": "product",
              "confidence": "HIGH",
              "source": "file",
              "name": "name",
              "value": "512a8e01-3268-4dbb-a7dc-df9a971abde4_Vulnerable-Dependencies"
            }
          ],
          "versionEvidence": []
        }
      },
      {
        "isVirtual": true,
        "fileName": "HtmlSanitizer:8.0.718",
        "filePath": "/src/512a8e01-3268-4dbb-a7dc-df9a971abde4_Vulnerable-Dependencies.csproj",
        "packages": [
          {
            "id": "pkg:nuget/HtmlSanitizer@8.0.718",
            "confidence": "HIGHEST",
            "url": "https://ossindex.sonatype.org/component/pkg:nuget/HtmlSanitizer@8.0.718?utm_source=dependency-check&utm_medium=integration&utm_content=12.1.3"
          }
        ],
        "vulnerabilities": [
          {
            "source": "NVD",
            "name": "CVE-2023-44390",
            "severity": "MEDIUM",
            "cwes": ["CWE-79"],
            "description": "HtmlSanitizer is a .NET library for cleaning HTML fragments and documents from constructs that can lead to XSS attacks. The vulnerability occurs in configurations where foreign content is allowed, i.e. either svg or math are in the list of allowed elements. In the case an application sanitizes user input with a vulnerable configuration, an attacker could bypass the sanitization and inject arbitrary HTML, including JavaScript code. Note that in the default configuration the vulnerability is not present. The vulnerability has been fixed in versions 8.0.723 and 8.1.722-beta (preview version).",
            "references": [
              { "source": "security-advisories@github.com", "url": "https://github.com/mganss/HtmlSanitizer/security/advisories/GHSA-43cp-6p3q-2pc4", "name": "VENDOR_ADVISORY" },
              { "source": "OSSIndex", "url": "http://web.nvd.nist.gov/view/vuln/detail?vulnId=CVE-2023-44390", "name": "http://web.nvd.nist.gov/view/vuln/detail?vulnId=CVE-2023-44390" },
              { "source": "OSSIndex", "url": "https://github.com/advisories/GHSA-43cp-6p3q-2pc4", "name": "https://github.com/advisories/GHSA-43cp-6p3q-2pc4" },
              { "source": "OSSINDEX", "url": "https://ossindex.sonatype.org/vulnerability/CVE-2023-44390?component-type=nuget&component-name=HtmlSanitizer&utm_source=dependency-check&utm_medium=integration&utm_content=12.1.3", "name": "[CVE-2023-44390] CWE-79: Improper Neutralization of Input During Web Page Generation ('Cross-site Scripting')" },
              { "source": "af854a3a-2127-422b-91ae-364da2661108", "url": "https://github.com/mganss/HtmlSanitizer/security/advisories/GHSA-43cp-6p3q-2pc4", "name": "VENDOR_ADVISORY" },
              { "source": "security-advisories@github.com", "url": "https://github.com/mganss/HtmlSanitizer/commit/ab29319866c020f0cc11e6b92228cd8039196c6e", "name": "PATCH" },
              { "source": "af854a3a-2127-422b-91ae-364da2661108", "url": "https://github.com/mganss/HtmlSanitizer/commit/ab29319866c020f0cc11e6b92228cd8039196c6e", "name": "PATCH" }
            ],
            "vulnerableSoftware": [
              { "software": { "versionEndExcluding": "8.0.723" } },
              { "software": {} }
            ]
          }
        ]
      },
      {
        "isVirtual": true,
        "fileName": "I18N:2.1.14",
        "filePath": "/src/512a8e01-3268-4dbb-a7dc-df9a971abde4_Vulnerable-Dependencies.csproj",
        "packages": [
          {
            "id": "pkg:nuget/I18N@2.1.14",
            "confidence": "HIGHEST",
            "url": "https://ossindex.sonatype.org/component/pkg:nuget/I18N@2.1.14?utm_source=dependency-check&utm_medium=integration&utm_content=12.1.3"
          }
        ],
        "vulnerabilities": [
          {
            "source": "NVD",
            "name": "CVE-2020-7791",
            "severity": "HIGH",
            "cwes": ["NVD-CWE-noinfo"],
            "description": "This affects the package i18n before 2.1.15. Vulnerability arises out of insufficient handling of erroneous language tags in src/i18n/Concrete/TextLocalizer.cs and src/i18n/LocalizedApplication.cs.",
            "references": [
              { "source": "report@snyk.io", "url": "https://github.com/turquoiseowl/i18n/issues/387", "name": "ISSUE_TRACKING,THIRD_PARTY_ADVISORY" },
              { "source": "af854a3a-2127-422b-91ae-364da2661108", "url": "https://lists.apache.org/thread.html/ra5047392edf1fecba441c9adc8807ed6c5f7d2cc71f2f3bb89f35371@<commits.druid.apache.org>" },
              { "source": "af854a3a-2127-422b-91ae-364da2661108", "url": "https://lists.apache.org/thread.html/r394b1ae54693609a60ea8aab02ff045dc92f593aa3aebff562e69958@<commits.druid.apache.org>" },
              { "source": "af854a3a-2127-422b-91ae-364da2661108", "url": "https://lists.apache.org/thread.html/r9744574911e7e4edf5f4eeae92a4ccc83e3723cec937950062bb8775@<commits.druid.apache.org>" },
              { "source": "report@snyk.io", "url": "https://lists.apache.org/thread.html/r394b1ae54693609a60ea8aab02ff045dc92f593aa3aebff562e69958@<commits.druid.apache.org>", "name": "ISSUE_TRACKING,THIRD_PARTY_ADVISORY" },
              { "source": "af854a3a-2127-422b-91ae-364da2661108", "url": "https://github.com/turquoiseowl/i18n/issues/387", "name": "ISSUE_TRACKING,THIRD_PARTY_ADVISORY" },
              { "source": "report@snyk.io", "url": "https://lists.apache.org/thread.html/ra5047392edf1fecba441c9adc8807ed6c5f7d2cc71f2f3bb89f35371@<commits.druid.apache.org>", "name": "PATCH,THIRD_PARTY_ADVISORY" },
              { "source": "af854a3a-2127-422b-91ae-364da2661108", "url": "https://github.com/turquoiseowl/i18n/commit/c418e3345313dc896c1951d8c46ab0b9b12fcbd3", "name": "PATCH,THIRD_PARTY_ADVISORY" },
              { "source": "af854a3a-2127-422b-91ae-364da2661108", "url": "https://lists.apache.org/thread.html/r1573c58dc283b05f7a40a3f5ff0079b5bbde0492d406ee0fe98d40b6@<commits.druid.apache.org>" },
              { "source": "report@snyk.io", "url": "https://lists.apache.org/thread.html/r1573c58dc283b05f7a40a3f5ff0079b5bbde0492d406ee0fe98d40b6@<commits.druid.apache.org>", "name": "THIRD_PARTY_ADVISORY" },
              { "source": "af854a3a-2127-422b-91ae-364da2661108", "url": "https://snyk.io/vuln/SNYK-DOTNET-I18N-1050179", "name": "THIRD_PARTY_ADVISORY" },
              { "source": "report@snyk.io", "url": "https://lists.apache.org/thread.html/r33dc233634aedb04fa77db3eb79ea12d15ca4da89fa46a1c585ecb0b@<commits.druid.apache.org>" },
              { "source": "af854a3a-2127-422b-91ae-364da2661108", "url": "https://lists.apache.org/thread.html/r2667286c8ceffaf893b16829b9612d8f7c4ee6b30362c6c1b583e3c2@<commits.druid.apache.org>" },
              { "source": "af854a3a-2127-422b-91ae-364da2661108", "url": "https://lists.apache.org/thread.html/r33dc233634aedb04fa77db3eb79ea12d15ca4da89fa46a1c585ecb0b@<commits.druid.apache.org>" },
              { "source": "report@snyk.io", "url": "https://lists.apache.org/thread.html/r2667286c8ceffaf893b16829b9612d8f7c4ee6b30362c6c1b583e3c2@<commits.druid.apache.org>" }
            ],
            "vulnerableSoftware": [
              { "software": { "versionEndExcluding": "2.1.15" } }
            ]
          }
        ]
      }
    ]
  };

  flatVulnerabilities: VulnerabilityRow[] = [];

  // For modal
  showModal = false;
  modalData: VulnerabilityRow | null = null;

  // For sorting
  sortColumn = 'severity';
  sortDirection: 'asc' | 'desc' = 'asc';

  reviewedCount = 0;

  ngOnInit(): void {
    this.flatVulnerabilities = this.flattenVulnerabilities();
    this.updateReviewCount(); // Initial count
  }

  // Ensure all references have a 'name' property
  private mapReferences(refs: { url: string; name?: string }[] | undefined): { url: string; name: string }[] {
    if (!refs) return [];
    return refs.map(ref => ({
      url: ref.url,
      name: ref.name ?? ref.url
    }));
  }

  private flattenVulnerabilities(): VulnerabilityRow[] {
    const rows: VulnerabilityRow[] = [];
    for (const dep of this.scaReport.dependencies ?? []) {
      const fileName = dep.fileName ?? '';
      const filePath = dep.filePath ?? '';
      const sha1 = dep.sha1 ??'';
      const sha256 = dep.sha256 ?? '';
      for (const vuln of dep.vulnerabilities ?? []) {
        rows.push({
          fileName,
          filePath,
          sha1,
          sha256,
          vulnerability: vuln.name ?? '',
          severity: vuln.severity ?? '',
          cwes: Array.isArray(vuln.cwes) ? vuln.cwes.join(', ') : '',
          description: vuln.description ?? '',
          references: this.mapReferences(vuln.references),
          status: '',
          comment: '',
          remediation: '',
          originalVulnerability: vuln
        });
      }
    }
    return rows;
  }

  getRemediation(vuln: Vulnerability): string {
    const vs = vuln.vulnerableSoftware?.[0]?.software;
    if (vs?.versionEndExcluding) {
      return `Upgrade to ${vs.versionEndExcluding} or newer.`;
    }
    return 'See references for patch info.';
  }

  updateReviewCount(): void {
    this.reviewedCount = this.flatVulnerabilities.filter(
      v => v.status !== 'Not Started'
    ).length;
  }

  openModal(vulnData: VulnerabilityRow): void {
    this.modalData = vulnData;
    this.showModal = true;
  }

  closeModal(): void {
    this.showModal = false;
    this.modalData = null;
  }

  sortBy(column: keyof VulnerabilityRow): void {
    const direction = this.sortColumn === column && this.sortDirection === 'asc' ? 'desc' : 'asc';
    this.sortColumn = column;
    this.sortDirection = direction;

    const severityOrder: Record<string, number> = { 'CRITICAL': 4, 'HIGH': 3, 'MEDIUM': 2, 'LOW': 1 };

    this.flatVulnerabilities.sort((a, b) => {
      const valA = a[column];
      const valB = b[column];

      if (column === 'severity' && typeof valA === 'string' && typeof valB === 'string') {
        const sevA = severityOrder[valA.toUpperCase()] || 0;
        const sevB = severityOrder[valB.toUpperCase()] || 0;
        return direction === 'asc' ? sevA - sevB : sevB - sevA;
      }

      if (valA !== undefined && valB !== undefined) {
        if (valA < valB) return direction === 'asc' ? -1 : 1;
        if (valA > valB) return direction === 'asc' ? 1 : -1;
      }
      return 0;
    });
  }

  getSeverityClass(severity: string): string {
    switch (severity.toLowerCase()) {
      case 'critical': return 'bg-red-700 text-white border-red-700';
      case 'high': return 'bg-red-500 text-white border-red-500';
      case 'medium': return 'bg-orange-400 text-white border-orange-400';
      case 'low': return 'bg-yellow-300 text-gray-900 border-yellow-300';
      default: return 'bg-gray-200 text-gray-700 border-gray-300';
    }
  }

  // Uncomment and use this function to fetch SCA report from an API endpoint
  // constructor(private http: HttpClient) {}
  //
  // getSCAReport(): Observable<any> {
  //   return this.http.get<any>('YOUR_API_ENDPOINT_URL_HERE');
  // }
}