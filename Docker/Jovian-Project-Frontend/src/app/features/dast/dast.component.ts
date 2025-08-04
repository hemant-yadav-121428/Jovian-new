import { Component } from '@angular/core';
import { CommonModule } from '@angular/common';

@Component({
  selector: 'app-dast',
  standalone: true,
  imports: [CommonModule],
  templateUrl: './dast.component.html',
})
export class DASTComponent {
  // Dummy summary data for pie chart and table
  pieChartData = {
    labels: ['High', 'Medium', 'Low', 'Informational', 'False Positives'],
    datasets: [{
      data: [0, 3, 6, 6, 0],
      backgroundColor: [
        '#e53935', // High
        '#fb8c00', // Medium
        '#43a047', // Low
        '#1e88e5', // Info
        '#bdbdbd'  // False Positives
      ],
      borderColor: '#fff',
      borderWidth: 2
    }]
  };
  pieChartType = 'pie';
  pieChartOptions = {
    plugins: {
      legend: {
        position: 'bottom',
        labels: { color: '#222', font: { size: 14 } }
      },
      title: { display: false }
    }
  };

  summaryForTable = [
    { name: 'High', count: 0, class: 'bg-red-100 text-red-700' },
    { name: 'Medium', count: 3, class: 'bg-yellow-100 text-yellow-700' },
    { name: 'Low', count: 6, class: 'bg-green-100 text-green-700' },
    { name: 'Informational', count: 6, class: 'bg-blue-100 text-blue-700' },
    { name: 'False Positives', count: 0, class: 'bg-gray-100 text-gray-700' }
  ];

  // Dummy site info and report data
  siteInfo = {
    alerts: [
      {
        name: 'SQL Injection',
        riskcode: 3,
        riskdesc: 'High',
        desc: 'SQL injection allows attackers to execute arbitrary SQL code.',
        solution: 'Use parameterized queries.',
        reference: 'https://owasp.org/www-community/attacks/SQL_Injection',
        count: 1,
        instances: [
          { uri: 'http://testphp.vulnweb.com/listproducts.php?cat=1', method: 'GET', evidence: 'id=1' }
        ]
      },
      {
        name: 'Cross-Site Scripting',
        riskcode: 2,
        riskdesc: 'Medium',
        desc: 'XSS allows attackers to inject scripts into web pages.',
        solution: 'Sanitize user input.',
        reference: 'https://owasp.org/www-community/attacks/xss/',
        count: 2,
        instances: [
          { uri: 'http://testphp.vulnweb.com/search.php?q=test', method: 'GET', evidence: '<script>' },
          { uri: 'http://testphp.vulnweb.com/comment.php', method: 'POST', evidence: '<img src=x onerror=alert(1)>' }
        ]
      },
      {
        name: 'Information Disclosure',
        riskcode: 1,
        riskdesc: 'Low',
        desc: 'Sensitive information is exposed.',
        solution: 'Remove sensitive data from responses.',
        reference: '',
        count: 3,
        instances: [
          { uri: 'http://testphp.vulnweb.com/info.php', method: 'GET', evidence: 'Server: Apache' },
          { uri: 'http://testphp.vulnweb.com/debug.php', method: 'GET', evidence: 'Debug info' },
          { uri: 'http://testphp.vulnweb.com/config.php', method: 'GET', evidence: 'Config details' }
        ]
      }
      // Add more dummy alerts as needed
    ]
  };

  reportData = {
    target: 'http://testphp.vulnweb.com',
    status: 'completed',
    results: {
      zap: {
        '@generated': 'Thu, 24 Jul 2025 05:48:54',
        '@version': '2.16.1',
        '@vendor': 'Checkmarx'
      }
    }
  };

  // For table rendering
  dummyData = [
    {
      name: 'SQL Injection',
      riskdesc: 'High',
      desc: 'SQL injection allows attackers to execute arbitrary SQL code.',
      solution: 'Use parameterized queries.',
      reference: 'https://owasp.org/www-community/attacks/SQL_Injection',
      count: 1,
      instances: [
        { uri: 'http://testphp.vulnweb.com/listproducts.php?cat=1', method: 'GET', evidence: 'id=1' }
      ]
    },
    {
      name: 'Cross-Site Scripting',
      riskdesc: 'Medium',
      desc: 'XSS allows attackers to inject scripts into web pages.',
      solution: 'Sanitize user input.',
      reference: 'https://owasp.org/www-community/attacks/xss/',
      count: 2,
      instances: [
        { uri: 'http://testphp.vulnweb.com/search.php?q=test', method: 'GET', evidence: '<script>' },
        { uri: 'http://testphp.vulnweb.com/comment.php', method: 'POST', evidence: '<img src=x onerror=alert(1)>' }
      ]
    },
    {
      name: 'Information Disclosure',
      riskdesc: 'Low',
      desc: 'Sensitive information is exposed.',
      solution: 'Remove sensitive data from responses.',
      reference: '',
      count: 3,
      instances: [
        { uri: 'http://testphp.vulnweb.com/info.php', method: 'GET', evidence: 'Server: Apache' },
        { uri: 'http://testphp.vulnweb.com/debug.php', method: 'GET', evidence: 'Debug info' },
        { uri: 'http://testphp.vulnweb.com/config.php', method: 'GET', evidence: 'Config details' }
      ]
    }
    // Add more dummy alerts as needed
  ];

  displayedAlerts = this.dummyData;

  // Helper methods for risk class and name
  getRiskClass(riskcode: number) {
    switch (riskcode) {
      case 3: return 'bg-red-50';
      case 2: return 'bg-yellow-50';
      case 1: return 'bg-green-50';
      case 0: return 'bg-blue-50';
      default: return 'bg-gray-50';
    }
  }
  getRiskName(riskcode: number) {
    switch (riskcode) {
      case 3: return 'High';
      case 2: return 'Medium';
      case 1: return 'Low';
      case 0: return 'Informational';
      default: return 'Unknown';
    }
  }
}
