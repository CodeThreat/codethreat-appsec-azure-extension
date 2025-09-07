import * as tl from 'azure-pipelines-task-lib/task';
import { Logger } from './logger';
import { CodeThreatApiClient as CLIApiClient } from '@codethreat/appsec-cli';
import * as fs from 'fs';
import * as path from 'path';

interface CodeThreatAPIConfig {
  apiKey: string;
  serverUrl: string;
  organizationName?: string;
  verbose?: boolean;
}

interface Repository {
  id: string;
  name: string;
  url: string;
  provider: string;
  organizationSlug?: string;
}

interface ScanResult {
  id: string;
  repositoryId: string;
  branch: string;
  status: 'pending' | 'running' | 'completed' | 'failed';
  violationCount: number;
  criticalCount: number;
  highCount: number;
  mediumCount: number;
  lowCount: number;
  securityScore?: number;
  scanDuration?: number;
  scanUrl?: string;
  completedAt?: Date;
}

interface ScanOptions {
  branch: string;
  wait: boolean;
}

interface ExportOptions {
  format: string;
  outputFile: string;
}

/**
 * CodeThreat API Client for Azure DevOps
 * Uses the CLI package as a dependency instead of external installation
 */
export class CodeThreatApiClient {
  private config: CodeThreatAPIConfig;
  private logger: Logger;
  private cliClient: CLIApiClient;

  constructor(config: CodeThreatAPIConfig, logger: Logger) {
    this.config = config;
    this.logger = logger;
    
    // Set environment variables for CLI API client
    process.env.CT_API_KEY = config.apiKey;
    process.env.CT_SERVER_URL = config.serverUrl;
    process.env.CT_VERBOSE = config.verbose?.toString() || 'false';
    
    if (config.organizationName) {
      process.env.CT_ORG_NAME = config.organizationName;
    }
    
    // Initialize CLI API client
    this.cliClient = new CLIApiClient();
  }

  /**
   * Validate API authentication
   */
  async validateAuth(): Promise<void> {
    try {
      this.logger.step('Validating API credentials');
      
      // Use real CLI API client
      await this.cliClient.validateAuth({
        includePermissions: true,
        includeOrganizations: true
      });
      
      this.logger.info('Authentication validated successfully');
    } catch (error) {
      throw new Error(`Authentication failed: ${error instanceof Error ? error.message : 'Unknown error'}`);
    }
  }

  /**
   * Find existing repository with flexible URL matching
   */
  async findRepository(repositoryUrl: string): Promise<Repository> {
    try {
      this.logger.step('Repository Setup', `Finding existing repository: ${repositoryUrl}`);

      // Generate all possible URL variations for Azure DevOps
      const urlVariations = this.normalizeAzureUrl(repositoryUrl);
      this.logger.debug('URL variations to try', { variations: urlVariations });

      let lastError: Error | null = null;
      
      // Try each URL variation until we find a match
      for (const urlVariation of urlVariations) {
        try {
          this.logger.debug(`Trying URL variation: ${urlVariation}`);
          
          const result = await this.cliClient.importRepository({
            url: urlVariation,
            name: this.extractRepoName(urlVariation),
            provider: 'azure_devops',
            autoScan: false,
            scanTypes: [],
            isPrivate: false
          });
          
          // If we found an existing repository, return it
          if (result.alreadyExists) {
            this.logger.info(`Repository found with URL: ${urlVariation}`);
            
            const repository: Repository = {
              id: result.repository.id,
              name: result.repository.name,
              url: result.repository.url,
              provider: result.repository.provider,
              organizationSlug: this.config.organizationName
            };

            this.logger.debug('Repository details', {
              id: repository.id,
              name: repository.name,
              provider: repository.provider,
              matchedUrl: urlVariation
            });

            return repository;
          } else {
            // Repository was auto-created, this means it wasn't found in existing repos
            this.logger.warning(`Repository auto-created with URL: ${urlVariation} - this suggests it wasn't pre-imported`);
          }
          
        } catch (error) {
          lastError = error instanceof Error ? error : new Error('Unknown error');
          this.logger.debug(`URL variation failed: ${urlVariation} - ${lastError.message}`);
          continue;
        }
      }

      // If we get here, no URL variation found an existing repository
      throw new Error(
        `Repository not found with any URL variation.\n` +
        `Tried URLs: ${urlVariations.join(', ')}\n` +
        `Please import this repository through the CodeThreat web interface first.\n` +
        `Make sure to use the exact URL format that matches your Azure DevOps repository.\n` +
        `Last error: ${lastError?.message || 'Unknown error'}`
      );

    } catch (error) {
      if (error instanceof Error && error.message.includes('Repository not found with any URL variation')) {
        throw error; // Re-throw our custom error
      }
      throw new Error(`Repository setup failed: ${error instanceof Error ? error.message : 'Unknown error'}`);
    }
  }

  /**
   * Execute security scan
   */
  async runScan(repositoryId: string, options: ScanOptions): Promise<ScanResult> {
    try {
      this.logger.step('Scan Execution', `Starting security scan`);

      // Use real CLI API client with fixed parameters (like Jenkins)
      const result = await this.cliClient.runScan({
        repositoryId,
        branch: options.branch,
        scanTypes: [], // Always empty array
        wait: options.wait,
        timeout: 43200, // 12 hours (fixed)
        pollInterval: 30, // 30 seconds (fixed)
        scanTrigger: 'azure_devops' as any // Fixed trigger type
      });
      
      const scanResult: ScanResult = {
        id: result.scan.id,
        repositoryId,
        branch: options.branch,
        status: result.synchronous ? 'completed' : 'running',
        violationCount: result.results?.total || 0,
        criticalCount: result.results?.critical || 0,
        highCount: result.results?.high || 0,
        mediumCount: result.results?.medium || 0,
        lowCount: result.results?.low || 0,
        securityScore: result.scan.securityScore,
        scanDuration: result.duration,
        completedAt: result.synchronous ? new Date() : undefined
      };

      // Generate scan URL
      scanResult.scanUrl = this.generateScanUrl(scanResult.id);

      this.logger.info('Scan execution completed');
      
      if (result.synchronous) {
        this.logger.info(`Scan completed in ${result.duration} seconds`);
        this.logger.info(`Violations found: ${scanResult.violationCount} (Critical: ${scanResult.criticalCount}, High: ${scanResult.highCount})`);
      } else {
        this.logger.info('Scan started asynchronously');
        this.logger.warning('Consider setting waitForCompletion: true for CI/CD workflows');
      }

      return scanResult;

    } catch (error) {
      throw new Error(`Scan execution failed: ${error instanceof Error ? error.message : 'Unknown error'}`);
    }
  }

  /**
   * Export scan results
   */
  async exportResults(scanId: string, options: ExportOptions): Promise<string> {
    try {
      this.logger.step('Results Export', `Exporting in ${options.format} format`);

      // Use real CLI API client
      const result = await this.cliClient.exportScanResults({
        scanId,
        format: options.format as any,
        includeMetadata: true
      });
      
      const outputPath = path.resolve(options.outputFile);
      
      // Write results to file
      let fileContent: string;
      if (typeof result.results === 'string') {
        fileContent = result.results;
      } else {
        fileContent = JSON.stringify(result.results, null, 2);
      }
      
      fs.writeFileSync(outputPath, fileContent);

      this.logger.info(`Results saved to: ${outputPath}`);
      return outputPath;

    } catch (error) {
      throw new Error(`Results export failed: ${error instanceof Error ? error.message : 'Unknown error'}`);
    }
  }

  /**
   * Extract repository name from URL
   */
  private extractRepoName(url: string): string {
    const match = url.match(/\/([^\/]+)(?:\.git)?$/);
    return match ? match[1] : 'unknown-repository';
  }

  /**
   * Normalize Azure DevOps URLs for flexible matching
   */
  private normalizeAzureUrl(url: string): string[] {
    // Remove protocol and credentials
    let cleanUrl = url.replace(/^https?:\/\//, '').replace(/^[^@]+@/, '');
    
    // Extract components from Azure DevOps URL
    // Format: dev.azure.com/org/project/_git/repo
    const azureMatch = cleanUrl.match(/^dev\.azure\.com\/([^\/]+)\/([^\/]+)\/_git\/([^\/\?]+)/);
    
    if (azureMatch) {
      const [, org, project, repo] = azureMatch;
      
      // Generate all possible URL variations
      return [
        // Original format
        url,
        // Without credentials
        `https://dev.azure.com/${org}/${project}/_git/${repo}`,
        // With credentials (common format)
        `https://${org}@dev.azure.com/${org}/${project}/_git/${repo}`,
        // .git suffix variations
        `https://dev.azure.com/${org}/${project}/_git/${repo}.git`,
        `https://${org}@dev.azure.com/${org}/${project}/_git/${repo}.git`,
        // Without protocol
        `dev.azure.com/${org}/${project}/_git/${repo}`,
        // SSH format
        `git@ssh.dev.azure.com:v3/${org}/${project}/${repo}`
      ];
    }
    
    // For non-Azure URLs, return original
    return [url];
  }

  /**
   * Generate URL to view scan results in CodeThreat dashboard
   */
  private generateScanUrl(scanId: string): string {
    const baseUrl = this.config.serverUrl.replace('/api', '').replace('api.', 'app.');
    
    if (this.config.organizationName) {
      return `${baseUrl}/${this.config.organizationName}/scans/${scanId}`;
    }
    
    return `${baseUrl}/scans/${scanId}`;
  }
}
