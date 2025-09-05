import * as tl from 'azure-pipelines-task-lib/task';

export interface TaskInputs {
  // Authentication
  apiKey: string;
  serverUrl: string;
  organizationName?: string;

  // Repository Configuration
  repositoryUrl: string;
  branch: string;

  // Scan Configuration
  scanTypes: string[];
  waitForCompletion: boolean;
  timeout: number;
  pollInterval: number;

  // Output Configuration
  outputFormat: string;
  outputFile: string;
  failOnCritical: boolean;
  failOnHigh: boolean;
  maxViolations: number;

  // Advanced Options
  skipImport: boolean;
  cliVersion: string;
  verbose: boolean;
}

export class TaskInputs {
  static parse(): TaskInputs {
    // Authentication inputs
    const apiKey = tl.getInput('apiKey', true);
    if (!apiKey) {
      throw new Error('API key is required. Please provide a valid CodeThreat API key.');
    }

    const serverUrl = tl.getInput('serverUrl', true) || 'https://app.codethreat.com';
    if (!this.isValidUrl(serverUrl)) {
      throw new Error('Invalid server URL. Please provide a valid CodeThreat server URL.');
    }

    const organizationName = tl.getInput('organizationName', false);

    // Repository configuration
    const repositoryUrl = tl.getInput('repositoryUrl', false) || 
                         tl.getVariable('Build.Repository.Uri') || 
                         '';
    
    const branch = tl.getInput('branch', false) || 
                  tl.getVariable('Build.SourceBranchName') || 
                  'main';

    // Scan configuration
    const scanTypesInput = tl.getInput('scanTypes', false) || 'sast,sca,secrets';
    const scanTypes = scanTypesInput.split(',').map(type => type.trim());

    const waitForCompletion = tl.getBoolInput('waitForCompletion', false) ?? true;
    
    const timeoutInput = tl.getInput('timeout', false) || '30';
    const timeout = parseInt(timeoutInput, 10);
    if (isNaN(timeout) || timeout < 1 || timeout > 120) {
      throw new Error('Timeout must be between 1 and 120 minutes');
    }

    const pollIntervalInput = tl.getInput('pollInterval', false) || '10';
    const pollInterval = parseInt(pollIntervalInput, 10);
    if (isNaN(pollInterval) || pollInterval < 5 || pollInterval > 60) {
      throw new Error('Poll interval must be between 5 and 60 seconds');
    }

    // Output configuration
    const outputFormat = tl.getInput('outputFormat', false) || 'json';
    const outputFile = tl.getInput('outputFile', false) || 'codethreat-results.json';
    const failOnCritical = tl.getBoolInput('failOnCritical', false) ?? true;
    const failOnHigh = tl.getBoolInput('failOnHigh', false) ?? false;
    
    const maxViolationsInput = tl.getInput('maxViolations', false) || '0';
    const maxViolations = parseInt(maxViolationsInput, 10);
    if (isNaN(maxViolations) || maxViolations < 0) {
      throw new Error('Maximum violations must be a non-negative number');
    }

    // Advanced options
    const skipImport = tl.getBoolInput('skipImport', false) ?? false;
    const cliVersion = tl.getInput('cliVersion', false) || 'latest';
    const verbose = tl.getBoolInput('verbose', false) ?? false;

    return {
      apiKey,
      serverUrl,
      organizationName,
      repositoryUrl,
      branch,
      scanTypes,
      waitForCompletion,
      timeout,
      pollInterval,
      outputFormat,
      outputFile,
      failOnCritical,
      failOnHigh,
      maxViolations,
      skipImport,
      cliVersion,
      verbose
    };
  }

  private static isValidUrl(url: string): boolean {
    try {
      new URL(url);
      return true;
    } catch {
      return false;
    }
  }
}
