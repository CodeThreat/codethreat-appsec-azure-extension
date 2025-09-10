import * as tl from 'azure-pipelines-task-lib/task';
import * as fs from 'fs';
import * as path from 'path';
import { TaskInputs } from './task-inputs';
import { Logger } from './logger';
import { CodeThreatApiClient } from './api-client';

export interface TaskOutputs {
  scanId: string;
  repositoryId: string;
  violationCount: number;
  criticalCount: number;
  highCount: number;
  mediumCount: number;
  lowCount: number;
  securityScore?: number;
  scanDuration?: number;
  scanUrl?: string;
  resultsFile: string;
}

export class CodeThreatTask {
  private inputs: TaskInputs;
  private logger: Logger;
  private apiClient: CodeThreatApiClient;

  constructor(inputs: TaskInputs, logger: Logger) {
    this.inputs = inputs;
    this.logger = logger;
    this.apiClient = new CodeThreatApiClient({
      apiKey: inputs.apiKey,
      serverUrl: inputs.serverUrl,
      organizationSlug: inputs.organizationSlug,
      verbose: inputs.verbose
    }, logger);
  }

  /**
   * Execute the complete CodeThreat security scan workflow
   */
  async execute(): Promise<TaskOutputs> {
    try {
      // Step 1: Validate authentication
      this.logger.startGroup('🔐 Authentication');
      await this.apiClient.validateAuth();
      this.logger.success('Authentication', 'Valid');
      this.logger.endGroup();

      // Step 2: Find existing repository (no auto-import)
      this.logger.startGroup('📁 Repository Setup');
      const repository = await this.apiClient.findRepository(this.inputs.repositoryUrl);
      this.logger.success('Repository Setup', `Repository ID: ${repository.id}`);
      this.logger.endGroup();

      // Step 3: Execute security scan
      this.logger.startGroup('🔍 Security Scan');
      const scanResult = await this.apiClient.runScan(repository.id, {
        branch: this.inputs.branch,
        wait: this.inputs.waitForCompletion
      });
      this.logger.success('Security Scan', `Scan ID: ${scanResult.id}`);
      this.logger.endGroup();

      // Step 4: Export and process results (if scan completed)
      let resultsFile = '';
      if (scanResult.status === 'completed') {
        this.logger.startGroup('📊 Results Processing');
        resultsFile = await this.apiClient.exportResults(scanResult.id, {
          format: this.inputs.outputFormat,
          outputFile: this.inputs.outputFile
        });
        this.logger.success('Results Processing', `${scanResult.violationCount} violations found`);
        this.logger.endGroup();
      } else {
        this.logger.info('Scan is running asynchronously - results will be available later');
        resultsFile = 'scan-pending';
      }

      // Step 5: Set Azure DevOps variables
      this.setAzureVariables(scanResult);

      // Step 6: Check failure conditions
      this.checkFailureConditions(scanResult);

      return {
        scanId: scanResult.id,
        repositoryId: repository.id,
        violationCount: scanResult.violationCount,
        criticalCount: scanResult.criticalCount,
        highCount: scanResult.highCount,
        mediumCount: scanResult.mediumCount,
        lowCount: scanResult.lowCount,
        securityScore: scanResult.securityScore,
        scanDuration: scanResult.scanDuration,
        scanUrl: scanResult.scanUrl,
        resultsFile
      };

    } catch (error) {
      this.logger.error('Task execution failed', { error: error instanceof Error ? error.message : 'Unknown error' });
      throw error;
    }
  }

  /**
   * Set Azure DevOps pipeline variables for downstream tasks
   */
  private setAzureVariables(scanResult: any): void {
    this.logger.info('Setting Azure DevOps pipeline variables for results tab');
    
    // Core scan results
    tl.setVariable('CodeThreat.ScanId', scanResult.id);
    tl.setVariable('CodeThreat.ViolationCount', scanResult.violationCount.toString());
    tl.setVariable('CodeThreat.CriticalCount', scanResult.criticalCount.toString());
    tl.setVariable('CodeThreat.HighCount', scanResult.highCount.toString());
    tl.setVariable('CodeThreat.MediumCount', scanResult.mediumCount.toString());
    tl.setVariable('CodeThreat.LowCount', scanResult.lowCount.toString());
    
    // Security score and performance
    if (scanResult.securityScore !== undefined) {
      tl.setVariable('CodeThreat.SecurityScore', scanResult.securityScore.toString());
    }
    
    if (scanResult.scanDuration !== undefined) {
      tl.setVariable('CodeThreat.ScanDuration', scanResult.scanDuration.toString());
    }
    
    // URLs and metadata
    if (scanResult.scanUrl) {
      tl.setVariable('CodeThreat.ScanUrl', scanResult.scanUrl);
    }
    
    // Repository information
    tl.setVariable('CodeThreat.Repository', this.inputs.repositoryUrl || 'Unknown');
    tl.setVariable('CodeThreat.Branch', this.inputs.branch || 'main');
    tl.setVariable('CodeThreat.ResultsFile', this.inputs.outputFile || 'codethreat-results.json');
    
    // Scan configuration
    tl.setVariable('CodeThreat.ScanTypes', 'SAST, SCA, SECRETS'); // Fixed scan types
    tl.setVariable('CodeThreat.Status', scanResult.status || 'completed');
    
    // Create a comprehensive JSON object for the results tab
    const resultsData = {
      critical: scanResult.criticalCount || 0,
      high: scanResult.highCount || 0,
      medium: scanResult.mediumCount || 0,
      low: scanResult.lowCount || 0,
      score: scanResult.securityScore || 0,
      duration: scanResult.scanDuration || 0,
      repository: this.extractRepoName(this.inputs.repositoryUrl),
      branch: this.inputs.branch || 'main',
      scanId: scanResult.id,
      totalViolations: scanResult.violationCount || 0,
      resultsFile: this.inputs.outputFile || 'codethreat-results.json',
      scanTypes: 'SAST, SCA, SECRETS',
      status: scanResult.status || 'completed',
      scanUrl: scanResult.scanUrl,
      violationTypes: scanResult.typeBreakdown || {}
    };
    
    // Set the complete results data as a JSON string for the results tab
    tl.setVariable('CodeThreat.ResultsData', JSON.stringify(resultsData));

    this.logger.debug('Azure DevOps variables set', {
      scanId: scanResult.id,
      violationCount: scanResult.violationCount,
      securityScore: scanResult.securityScore,
      repository: resultsData.repository
    });
  }

  /**
   * Extract repository name from URL for display
   */
  private extractRepoName(url: string): string {
    if (!url) return 'Unknown Repository';
    
    // Handle Azure DevOps URLs
    const azureMatch = url.match(/\/_git\/([^\/\?]+)/);
    if (azureMatch) {
      return azureMatch[1];
    }
    
    // Handle GitHub/GitLab URLs
    const gitMatch = url.match(/\/([^\/]+)(?:\.git)?(?:\/)?$/);
    if (gitMatch) {
      return gitMatch[1];
    }
    
    return 'Unknown Repository';
  }

  /**
   * Check if build should fail based on violation counts
   */
  private checkFailureConditions(scanResult: any): void {
    const { criticalCount, highCount, violationCount } = scanResult;

    if (this.inputs.failOnCritical && criticalCount > 0) {
      throw new Error(`Build failed: ${criticalCount} critical vulnerabilities found`);
    }

    if (this.inputs.failOnHigh && highCount > 0) {
      throw new Error(`Build failed: ${highCount} high severity vulnerabilities found`);
    }

    if (this.inputs.maxViolations > 0 && violationCount > this.inputs.maxViolations) {
      throw new Error(`Build failed: ${violationCount} violations exceed maximum allowed (${this.inputs.maxViolations})`);
    }

    // Log success conditions
    if (criticalCount === 0) {
      this.logger.info('✅ No critical vulnerabilities found');
    }

    if (highCount === 0 || !this.inputs.failOnHigh) {
      this.logger.info(`✅ High severity check passed (${highCount} found, fail-on-high: ${this.inputs.failOnHigh})`);
    }

    if (this.inputs.maxViolations > 0) {
      this.logger.info(`✅ Violation count check passed (${violationCount}/${this.inputs.maxViolations})`);
    }
  }
}
