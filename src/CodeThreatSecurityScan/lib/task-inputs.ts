import * as tl from 'azure-pipelines-task-lib/task';

export interface TaskInputs {
  // Authentication
  apiKey: string;
  serverUrl: string;
  organizationSlug: string;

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
  static fromEnvironment(): TaskInputs {
    return TaskInputs.parse();
  }

  static parse(): TaskInputs {
    // Authentication inputs
    // Authentication - Service connection or manual API key
    const serviceConnection = tl.getInput('connectedServiceName', false);
    let apiKey: string;
    let serverUrl: string;

    if (serviceConnection) {
      // Use service connection
      apiKey = tl.getEndpointAuthorizationParameter(serviceConnection, 'apitoken', false) || '';
      serverUrl = tl.getEndpointUrl(serviceConnection, false) || '';
    } else {
      // Use manual inputs
      apiKey = tl.getInput('apiKey', false) || '';
      serverUrl = tl.getInput('serverUrl', false) || '';
    }

    // Validate authentication
    if (!apiKey) {
      throw new Error('Authentication required: Either provide a service connection or manual API key.');
    }
    if (!serverUrl) {
      throw new Error('Server URL is required. Please provide a valid CodeThreat server URL.');
    }
    if (!this.isValidUrl(serverUrl)) {
      throw new Error('Invalid server URL format. Please provide a valid CodeThreat server URL.');
    }

    const organizationSlug = tl.getInput('organizationSlug', true) || '';
    
    if (!organizationSlug) {
      throw new Error('Organization slug is required. Please provide a valid organization slug.');
    }

    // Repository configuration
    const repositoryUrl = tl.getInput('repositoryUrl', false) || 
                         tl.getVariable('Build.Repository.Uri') || 
                         '';
    
    const branch = tl.getInput('branch', false) || 
                  tl.getVariable('Build.SourceBranchName') || 
                  'main';

    // Scan configuration (fixed values like Jenkins)
    const scanTypes: string[] = []; // Always empty array
    const waitForCompletion = tl.getBoolInput('waitForCompletion', false) ?? true;
    const timeout = 43200; // 12 hours (fixed)
    const pollInterval = 30; // 30 seconds (fixed)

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
      organizationSlug,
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
