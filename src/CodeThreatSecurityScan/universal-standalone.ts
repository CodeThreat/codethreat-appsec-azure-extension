/**
 * Universal Azure DevOps Task for CodeThreat Security Scan
 * Compatible with ALL Azure DevOps environments:
 * - Azure DevOps Services (cloud)
 * - Azure DevOps Server (on-premises)
 * - Self-hosted agents (Windows, Linux, macOS)
 * - Microsoft-hosted agents
 * - Custom agent pools
 * - Corporate networks with proxies
 * - Air-gapped environments
 */

import * as fs from 'fs';
import * as path from 'path';
import * as os from 'os';
import * as crypto from 'crypto';
import { spawn, exec } from 'child_process';
import { promisify } from 'util';

const execAsync = promisify(exec);

interface TaskInputs {
  connectedServiceName?: string;
  apiKey: string;
  serverUrl: string;
  organizationName?: string;
  repositoryUrl: string;
  branch: string;
  scanTypes: string[];
  waitForCompletion: boolean;
  timeout: number;
  pollInterval: number;
  outputFormat: string;
  outputFile: string;
  failOnCritical: boolean;
  failOnHigh: boolean;
  maxViolations: number;
  skipImport: boolean;
  cliVersion: string;
  verbose: boolean;
}

interface EnvironmentInfo {
  platform: string;
  architecture: string;
  isWindows: boolean;
  isLinux: boolean;
  isMacOS: boolean;
  agentType: 'hosted' | 'self-hosted' | 'unknown';
  hasInternet: boolean;
  hasNodeJS: boolean;
  hasNPM: boolean;
  hasCurl: boolean;
  hasWget: boolean;
  hasPowerShell: boolean;
}

class UniversalLogger {
  private verbose: boolean;

  constructor(verbose = false) {
    this.verbose = verbose || process.env.SYSTEM_DEBUG === 'true';
  }

  info(message: string): void {
    // Flush immediately to Azure DevOps
    process.stdout.write(`##[command]ℹ️ ${message}\n`);
  }

  success(message: string): void {
    process.stdout.write(`##[command]✅ ${message}\n`);
  }

  warning(message: string): void {
    process.stdout.write(`##vso[task.logissue type=warning]⚠️ ${message}\n`);
  }

  error(message: string): void {
    process.stdout.write(`##vso[task.logissue type=error]❌ ${message}\n`);
  }

  debug(message: string): void {
    if (this.verbose) {
      process.stdout.write(`##[debug]🔍 ${message}\n`);
    }
  }

  step(message: string): void {
    process.stdout.write(`##[command]🔄 ${message}\n`);
  }

  section(title: string): void {
    process.stdout.write(`##[section]📋 ${title}\n`);
  }

  progress(message: string): void {
    // Real-time progress with timestamp
    const timestamp = new Date().toLocaleTimeString();
    process.stdout.write(`##[command]📦 [${timestamp}] ${message}\n`);
  }

  realtime(message: string): void {
    // Immediate output without buffering
    process.stdout.write(`${message}\n`);
  }
}

class EnvironmentDetector {
  private logger: UniversalLogger;

  constructor(logger: UniversalLogger) {
    this.logger = logger;
  }

  async detect(): Promise<EnvironmentInfo> {
    const platform = os.platform();
    const arch = os.arch();
    
    const info: EnvironmentInfo = {
      platform: this.normalizePlatform(platform),
      architecture: this.normalizeArchitecture(arch),
      isWindows: platform === 'win32',
      isLinux: platform === 'linux',
      isMacOS: platform === 'darwin',
      agentType: this.detectAgentType(),
      hasInternet: await this.checkInternetAccess(),
      hasNodeJS: await this.checkCommand('node'),
      hasNPM: await this.checkCommand('npm'),
      hasCurl: await this.checkCommand('curl'),
      hasWget: await this.checkCommand('wget'),
      hasPowerShell: await this.checkCommand('powershell')
    };

    this.logger.section('Environment Detection');
    this.logger.info(`Platform: ${info.platform} (${info.architecture})`);
    this.logger.info(`Agent Type: ${info.agentType}`);
    this.logger.info(`Internet Access: ${info.hasInternet ? 'Available' : 'Restricted'}`);
    this.logger.info(`Node.js: ${info.hasNodeJS ? 'Available' : 'Not Available'}`);
    this.logger.info(`NPM: ${info.hasNPM ? 'Available' : 'Not Available'}`);
    this.logger.debug(`Download Tools: curl=${info.hasCurl}, wget=${info.hasWget}, powershell=${info.hasPowerShell}`);

    return info;
  }

  private normalizePlatform(platform: string): string {
    switch (platform) {
      case 'win32': return 'windows';
      case 'darwin': return 'darwin';
      case 'linux': return 'linux';
      default: return 'linux'; // Default fallback
    }
  }

  private normalizeArchitecture(arch: string): string {
    switch (arch) {
      case 'x64': return 'amd64';
      case 'arm64': return 'arm64';
      case 'arm': return 'arm64';
      default: return 'amd64'; // Default fallback
    }
  }

  private detectAgentType(): 'hosted' | 'self-hosted' | 'unknown' {
    // Azure DevOps environment variables
    const agentName = process.env.AGENT_NAME || '';
    const agentMachineName = process.env.AGENT_MACHINENAME || '';
    
    // Microsoft-hosted agents have specific naming patterns
    if (agentName.includes('Hosted Agent') || agentName.includes('Azure Pipelines')) {
      return 'hosted';
    }
    
    // Self-hosted agents typically have custom names
    if (agentMachineName && !agentMachineName.includes('fv-az')) {
      return 'self-hosted';
    }
    
    return 'unknown';
  }

  private async checkInternetAccess(): Promise<boolean> {
    // Azure DevOps hosted agents ALWAYS have internet access
    // Self-hosted agents might be restricted
    
    // Check if we're on Azure DevOps hosted agent
    const agentName = process.env.AGENT_NAME || '';
    if (agentName.includes('Hosted Agent') || agentName.includes('Azure Pipelines')) {
      return true; // Microsoft-hosted agents always have internet
    }
    
    // For self-hosted agents, try a quick connectivity test
    try {
      // Try to reach NPM registry (most likely to work in corporate environments)
      await execAsync('curl -s --max-time 5 https://registry.npmjs.org/ > /dev/null', { timeout: 6000 });
      return true;
    } catch {
      try {
        // Windows PowerShell test
        await execAsync('powershell -Command "Test-NetConnection -ComputerName registry.npmjs.org -Port 443 -WarningAction SilentlyContinue"', { timeout: 6000 });
        return true;
      } catch {
        // If both fail, assume restricted but don't give up
        return false;
      }
    }
  }

  private async checkCommand(command: string): Promise<boolean> {
    try {
      await execAsync(`${command} --version`, { timeout: 3000 });
      return true;
    } catch {
      try {
        // Try alternative check
        await execAsync(`which ${command}`, { timeout: 3000 });
        return true;
      } catch {
        try {
          // Windows where command
          await execAsync(`where ${command}`, { timeout: 3000 });
          return true;
        } catch {
          return false;
        }
      }
    }
  }
}

class UniversalCLIInstaller {
  private logger: UniversalLogger;
  private env: EnvironmentInfo;
  private cliVersion: string;

  constructor(logger: UniversalLogger, env: EnvironmentInfo, cliVersion: string) {
    this.logger = logger;
    this.env = env;
    this.cliVersion = cliVersion;
  }

  async install(): Promise<string> {
    this.logger.section('CLI Installation Strategy');

    // Strategy 1: Check if CLI already exists (pre-installed)
    const existingCLI = await this.findExistingCLI();
    if (existingCLI) {
      this.logger.success(`Using existing CLI: ${existingCLI}`);
      return existingCLI;
    }

    // Strategy 2: NPM installation (if available - try even if internet seems restricted)
    if (this.env.hasNPM) {
      try {
        this.logger.step('Attempting NPM installation...');
        const npmCLI = await this.installViaNPM();
        if (npmCLI) {
          this.logger.success('CLI installed via NPM');
          return npmCLI;
        }
      } catch (error) {
        this.logger.warning(`NPM installation failed: ${error}`);
      }
    }

    // Strategy 3: Binary download (try regardless of internet detection)
    if (this.env.hasCurl || this.env.hasWget || this.env.hasPowerShell) {
      try {
        this.logger.step('Attempting binary download...');
        const binaryCLI = await this.installViaBinary();
        this.logger.success('CLI installed via binary download');
        return binaryCLI;
      } catch (error) {
        this.logger.warning(`Binary installation failed: ${error}`);
      }
    }

    // Strategy 4: Error - no installation method available
    throw new Error('CLI installation failed: No installation method available. Please ensure Node.js/npm is installed or pre-install the CLI in your agent.');
  }

  private async findExistingCLI(): Promise<string | null> {
    const possiblePaths = [
      'codethreat',
      '/usr/local/bin/codethreat',
      '/opt/codethreat/codethreat',
      'C:\\Program Files\\CodeThreat\\codethreat.exe',
      'C:\\Tools\\codethreat.exe'
    ];

    for (const cliPath of possiblePaths) {
      try {
        await execAsync(`${cliPath} --version`, { timeout: 3000 });
        this.logger.debug(`Found existing CLI: ${cliPath}`);
        return cliPath;
      } catch {
        // Continue to next path
      }
    }

    return null;
  }

  private async installViaNPM(): Promise<string | null> {
    try {
      this.logger.step('Installing CodeThreat CLI via NPM...');
      
      // Use real-time command execution for npm install
      const installCommand = 'npm';
      const installArgs = ['install', '-g', `@codethreat/appsec-cli@${this.cliVersion}`];
      
      try {
        this.logger.debug(`Running: ${installCommand} ${installArgs.join(' ')}`);
        
        // Use spawn directly for streaming npm output
        const npmResult = await new Promise<void>((resolve, reject) => {
          const child = spawn(installCommand, installArgs, {
            stdio: ['pipe', 'pipe', 'pipe'],
            env: { ...process.env, NPM_CONFIG_LOGLEVEL: 'info' },
            shell: os.platform() === 'win32'
          });
          
          child.stdout?.on('data', (data) => {
            const output = data.toString();
            const lines = output.split('\n').filter(line => line.trim());
            for (const line of lines) {
              if (line.includes('npm') || line.includes('added') || line.includes('changed') || line.includes('audited')) {
                this.logger.realtime(`📦 ${line.trim()}`);
              }
            }
          });
          
          child.stderr?.on('data', (data) => {
            const output = data.toString();
            const lines = output.split('\n').filter(line => line.trim());
            for (const line of lines) {
              if (line.includes('WARN')) {
                this.logger.warning(line.trim());
              } else if (line.includes('ERR')) {
                this.logger.error(line.trim());
              }
            }
          });
          
          child.on('close', (code) => {
            if (code === 0) {
              resolve();
            } else {
              reject(new Error(`NPM install failed with code ${code}`));
            }
          });
          
          child.on('error', (error) => {
            reject(new Error(`NPM install failed: ${error.message}`));
          });
        });
        
        this.logger.success(`NPM install completed`);
        
        // Verify installation with multiple possible CLI names
        this.logger.step('Verifying CLI installation...');
        const cliCommands = ['codethreat', 'npx @codethreat/appsec-cli'];
        
        for (const cliCommand of cliCommands) {
          try {
            await execAsync(`${cliCommand} --version`, { timeout: 10000 });
            this.logger.success(`CLI verification successful: ${cliCommand}`);
            return cliCommand;
          } catch (verifyError) {
            this.logger.debug(`CLI verification failed for ${cliCommand}: ${verifyError}`);
          }
        }
        
        throw new Error('CLI installed but not accessible');
        
      } catch (installError) {
        throw installError;
      }
      
    } catch (error) {
      this.logger.debug(`NPM installation failed: ${error}`);
      return null;
    }
  }

  private async installViaBinary(): Promise<string> {
    const binaryName = `codethreat-${this.env.platform}-${this.env.architecture}${this.env.isWindows ? '.exe' : ''}`;
    const binaryUrl = `https://github.com/CodeThreat/codethreat-appsec-cli/releases/download/latest/${binaryName}`;
    
    // Use a unique filename to avoid conflicts
    const uniqueId = crypto.randomBytes(8).toString('hex');
    const localPath = path.join(process.cwd(), `codethreat-${uniqueId}${this.env.isWindows ? '.exe' : ''}`);
    
    this.logger.step(`Downloading CLI binary: ${binaryName}`);
    this.logger.info(`📥 Download URL: ${binaryUrl}`);
    this.logger.info(`📁 Local path: ${localPath}`);

    // Show progress during download
    const downloadProgressInterval = setInterval(() => {
      this.logger.info('📦 Binary download in progress...');
    }, 5000); // Show progress every 5 seconds

    // Try multiple download methods
    const downloadMethods = [
      { name: 'curl', method: () => this.downloadWithCurl(binaryUrl, localPath) },
      { name: 'PowerShell', method: () => this.downloadWithPowerShell(binaryUrl, localPath) },
      { name: 'wget', method: () => this.downloadWithWget(binaryUrl, localPath) },
      { name: 'Node.js native', method: () => this.downloadWithNode(binaryUrl, localPath) }
    ];

    let lastError: Error | null = null;

    for (const { name, method } of downloadMethods) {
      try {
        this.logger.info(`🔄 Trying download method: ${name}`);
        await method();
        
        clearInterval(downloadProgressInterval);
        
        // Verify download
        if (fs.existsSync(localPath)) {
          this.logger.success(`✅ Binary downloaded successfully via ${name}`);
          
          // Make executable on Unix systems
          if (!this.env.isWindows) {
            fs.chmodSync(localPath, 0o755);
            this.logger.debug('Made binary executable');
          }
          
          // Test binary
          this.logger.step('Testing binary execution...');
          try {
            await execAsync(`"${localPath}" --version`, { timeout: 10000 });
            this.logger.success('✅ Binary verification successful');
            return localPath;
          } catch (testError) {
            this.logger.warning(`Binary test failed: ${testError}`);
            // Continue to next method
          }
        } else {
          this.logger.warning(`Download appeared successful but file not found: ${localPath}`);
        }
      } catch (error) {
        this.logger.warning(`Download method ${name} failed: ${error}`);
        lastError = error instanceof Error ? error : new Error(String(error));
        // Continue to next method
      }
    }

    clearInterval(downloadProgressInterval);
    throw new Error(`All binary download methods failed. Last error: ${lastError?.message || 'Unknown'}`);
  }

  private async downloadWithCurl(url: string, localPath: string): Promise<void> {
    if (!this.env.hasCurl) throw new Error('curl not available');
    
    const curlCommand = this.env.isWindows ? 'curl.exe' : 'curl';
    await execAsync(`${curlCommand} -L -f -o "${localPath}" "${url}"`, { timeout: 60000 });
  }

  private async downloadWithPowerShell(url: string, localPath: string): Promise<void> {
    if (!this.env.isWindows || !this.env.hasPowerShell) throw new Error('PowerShell not available');
    
    const psCommand = `Invoke-WebRequest -Uri '${url}' -OutFile '${localPath}' -UseBasicParsing`;
    await execAsync(`powershell -Command "${psCommand}"`, { timeout: 60000 });
  }

  private async downloadWithWget(url: string, localPath: string): Promise<void> {
    if (!this.env.hasWget) throw new Error('wget not available');
    
    await execAsync(`wget -O "${localPath}" "${url}"`, { timeout: 60000 });
  }

  private async downloadWithNode(url: string, localPath: string): Promise<void> {
    // Pure Node.js download (no external dependencies)
    const https = require('https');
    const http = require('http');
    
    return new Promise((resolve, reject) => {
      const client = url.startsWith('https:') ? https : http;
      
      const request = client.get(url, (response: any) => {
        if (response.statusCode === 302 || response.statusCode === 301) {
          // Handle redirects
          return this.downloadWithNode(response.headers.location, localPath).then(resolve).catch(reject);
        }
        
        if (response.statusCode !== 200) {
          reject(new Error(`Download failed: ${response.statusCode}`));
          return;
        }

        const fileStream = fs.createWriteStream(localPath);
        response.pipe(fileStream);
        
        fileStream.on('finish', () => {
          fileStream.close();
          resolve();
        });
        
        fileStream.on('error', reject);
      });
      
      request.on('error', reject);
      request.setTimeout(60000, () => {
        request.destroy();
        reject(new Error('Download timeout'));
      });
    });
  }

}

class UniversalTaskRunner {
  private inputs: TaskInputs;
  private logger: UniversalLogger;
  private env!: EnvironmentInfo;
  private cliPath: string = '';

  constructor() {
    this.inputs = this.parseInputs();
    this.logger = new UniversalLogger(this.inputs.verbose);
  }

  async run(): Promise<void> {
    try {
      this.logger.info('🚀 Starting Universal CodeThreat Security Scan');
      this.logger.info(`Repository: ${process.env.BUILD_REPOSITORY_NAME || 'Unknown'}`);
      this.logger.info(`Branch: ${this.inputs.branch}`);
      this.logger.info(`Agent: ${process.env.AGENT_NAME || 'Unknown'}`);

      // Detect environment capabilities
      const detector = new EnvironmentDetector(this.logger);
      this.env = await detector.detect();

      // Setup environment
      this.setupEnvironment();

      // Install CLI with universal compatibility
      const installer = new UniversalCLIInstaller(this.logger, this.env, this.inputs.cliVersion);
      this.cliPath = await installer.install();

      // Execute scan workflow
      const repositoryId = await this.importRepository();
      const scanId = await this.runScan(repositoryId);
      const results = await this.exportResults(scanId);

      // Set outputs
      this.setOutputs(repositoryId, scanId, results);

      // Check failure conditions
      this.checkFailureConditions(results);

      this.logger.success('CodeThreat Security Scan completed successfully');

    } catch (error) {
      this.handleTaskError(error);
    }
  }

  private handleTaskError(error: unknown): void {
    let errorMessage = 'Unknown error occurred';
    let errorDetails = '';
    let errorSource = 'Unknown';

    if (error instanceof Error) {
      errorMessage = error.message;
      errorDetails = error.stack || '';
      
      // Categorize error source for better debugging
      if (error.message.includes('CLI installation failed')) {
        errorSource = 'CLI Installation';
      } else if (error.message.includes('Authentication failed') || error.message.includes('401')) {
        errorSource = 'Authentication';
      } else if (error.message.includes('Repository import failed') || error.message.includes('Repository setup failed')) {
        errorSource = 'Repository Import';
      } else if (error.message.includes('Scan execution failed') || error.message.includes('Scan failed')) {
        errorSource = 'Scan Execution';
      } else if (error.message.includes('Results export failed') || error.message.includes('Results processing failed')) {
        errorSource = 'Results Export';
      } else if (error.message.includes('Build failed')) {
        errorSource = 'Build Protection (Security Policy)';
      } else if (error.message.includes('Command execution failed') || error.message.includes('spawn')) {
        errorSource = 'CLI Command Execution';
      } else if (error.message.includes('timeout') || error.message.includes('TIMEOUT')) {
        errorSource = 'Timeout';
      } else if (error.message.includes('Network') || error.message.includes('ENOTFOUND') || error.message.includes('ECONNREFUSED')) {
        errorSource = 'Network/Connectivity';
      }
    }

    // Log detailed error information
    this.logger.error(`❌ TASK FAILED - ${errorSource}`);
    this.logger.error(`Error: ${errorMessage}`);
    
    if (this.inputs.verbose && errorDetails) {
      console.log(`##[error]Full Error Details:\n${errorDetails}`);
    }

    // Provide actionable guidance based on error type
    this.provideErrorGuidance(errorSource, errorMessage);

    // Set comprehensive error outputs
    this.setVariable('CodeThreat.Error', errorMessage);
    this.setVariable('CodeThreat.ErrorSource', errorSource);
    this.setVariable('CodeThreat.Success', 'false');
    
    // Log environment info for debugging
    if (this.env) {
      console.log(`##[error]Environment Info: Platform=${this.env.platform}, Agent=${this.env.agentType}, Internet=${this.env.hasInternet}, Node=${this.env.hasNodeJS}, NPM=${this.env.hasNPM}`);
    }
    
    process.exit(1);
  }

  private provideErrorGuidance(errorSource: string, errorMessage: string): void {
    switch (errorSource) {
      case 'CLI Installation':
        this.logger.error('💡 Solution: Ensure Node.js and npm are available, or pre-install the CLI in your agent');
        this.logger.error('   - For self-hosted agents: npm install -g @codethreat/appsec-cli');
        this.logger.error('   - For air-gapped: Pre-install CLI binary in agent image');
        break;
        
      case 'Authentication':
        this.logger.error('💡 Solution: Check your CodeThreat API key and server URL');
        this.logger.error('   - Verify CODETHREAT_API_KEY is set correctly in variable group');
        this.logger.error('   - Ensure API key has required permissions');
        this.logger.error('   - Check server URL is accessible from your agent');
        break;
        
      case 'Repository Import':
        this.logger.error('💡 Solution: Check repository URL and permissions');
        this.logger.error('   - Verify repository URL is correct and accessible');
        this.logger.error('   - Ensure CodeThreat has access to the repository');
        break;
        
      case 'Scan Execution':
        this.logger.error('💡 Solution: Check scan configuration and limits');
        this.logger.error('   - Verify scan types are supported by your plan');
        this.logger.error('   - Check if you have reached scan limits');
        this.logger.error('   - Try increasing timeout for large repositories');
        break;
        
      case 'Results Export':
        this.logger.error('💡 Solution: Check scan completion and export permissions');
        this.logger.error('   - Ensure scan completed successfully');
        this.logger.error('   - Verify output file path is writable');
        break;
        
      case 'Network/Connectivity':
        this.logger.error('💡 Solution: Check network connectivity and proxy settings');
        this.logger.error('   - Verify internet access from agent');
        this.logger.error('   - Check corporate proxy configuration');
        this.logger.error('   - Ensure required URLs are whitelisted');
        break;
        
      case 'Timeout':
        this.logger.error('💡 Solution: Increase timeout or use asynchronous scanning');
        this.logger.error('   - Increase timeout value for large repositories');
        this.logger.error('   - Set waitForCompletion: false for very large scans');
        break;
        
      case 'CLI Command Execution':
        this.logger.error('💡 Solution: Check CLI installation and permissions');
        this.logger.error('   - Verify CLI binary is executable');
        this.logger.error('   - Check file permissions on downloaded binary');
        this.logger.error('   - Try enabling verbose mode for more details');
        break;
        
      default:
        this.logger.error('💡 Solution: Enable verbose mode and check logs for more details');
        this.logger.error('   - Set verbose: true in task inputs');
        this.logger.error('   - Check Azure DevOps agent logs');
        this.logger.error('   - Contact CodeThreat support with error details');
    }
  }

  private parseInputs(): TaskInputs {
    // Check if service connection is provided
    const connectedServiceName = this.getInput('connectedServiceName', false);
    let apiKey = '';
    let serverUrl = 'https://app.codethreat.com';

    if (connectedServiceName) {
      // Get credentials from service connection
      const serviceConnection = this.getServiceConnectionCredentials(connectedServiceName);
      apiKey = serviceConnection.apiKey;
      serverUrl = serviceConnection.serverUrl;
    } else {
      // Use manual inputs
      apiKey = this.getInput('apiKey', true);
      serverUrl = this.getInput('serverUrl', true, 'https://app.codethreat.com');
    }

    return {
      connectedServiceName,
      apiKey,
      serverUrl,
      organizationName: this.getInput('organizationName', false),
      repositoryUrl: this.getInput('repositoryUrl', false, process.env.BUILD_REPOSITORY_URI || ''),
      branch: this.getInput('branch', false, process.env.BUILD_SOURCEBRANCHNAME || 'main'),
      scanTypes: (this.getInput('scanTypes', false, 'sast,sca,secrets')).split(',').map(s => s.trim()),
      waitForCompletion: this.getBoolInput('waitForCompletion', false, true),
      timeout: parseInt(this.getInput('timeout', false, '30')),
      pollInterval: parseInt(this.getInput('pollInterval', false, '10')),
      outputFormat: this.getInput('outputFormat', false, 'json'),
      outputFile: this.getInput('outputFile', false, 'codethreat-results.json'),
      failOnCritical: this.getBoolInput('failOnCritical', false, true),
      failOnHigh: this.getBoolInput('failOnHigh', false, false),
      maxViolations: parseInt(this.getInput('maxViolations', false, '0')),
      skipImport: this.getBoolInput('skipImport', false, false),
      cliVersion: this.getInput('cliVersion', false, 'latest'),
      verbose: this.getBoolInput('verbose', false, false)
    };
  }

  private getInput(name: string, required: boolean, defaultValue?: string): string {
    const envName = `INPUT_${name.toUpperCase()}`;
    const value = process.env[envName] || defaultValue || '';
    
    if (required && !value) {
      throw new Error(`Input '${name}' is required`);
    }
    
    return value;
  }

  private getBoolInput(name: string, required: boolean, defaultValue?: boolean): boolean {
    const value = this.getInput(name, required, defaultValue?.toString());
    return value.toLowerCase() === 'true';
  }

  private getServiceConnectionCredentials(connectionName: string): { apiKey: string; serverUrl: string } {
    // Get service connection details from environment variables
    // Azure DevOps sets these automatically for service connections
    const endpointUrl = process.env[`ENDPOINT_URL_${connectionName.toUpperCase()}`] || 'https://app.codethreat.com';
    const endpointAuth = process.env[`ENDPOINT_AUTH_${connectionName.toUpperCase()}`];
    
    // Parse authentication data (Azure DevOps format)
    let apiKey = '';
    try {
      if (endpointAuth) {
        const authData = JSON.parse(endpointAuth);
        apiKey = authData.parameters?.apitoken || authData.apitoken || '';
      }
    } catch (error) {
      // Fallback: try direct environment variable
      apiKey = process.env[`ENDPOINT_AUTH_PARAMETER_${connectionName.toUpperCase()}_APITOKEN`] || '';
    }

    if (!apiKey) {
      throw new Error(`Failed to get API key from service connection '${connectionName}'. Ensure the service connection is configured correctly.`);
    }

    return {
      apiKey,
      serverUrl: endpointUrl
    };
  }

  private setupEnvironment(): void {
    process.env.CT_API_KEY = this.inputs.apiKey;
    process.env.CT_SERVER_URL = this.inputs.serverUrl;
    
    if (this.inputs.organizationName) {
      process.env.CT_ORG_NAME = this.inputs.organizationName;
    }
    
    if (this.inputs.verbose) {
      process.env.CT_VERBOSE = 'true';
    }

    process.env.CT_COLORS = 'false';
    process.env.CT_FAIL_ON_CRITICAL = this.inputs.failOnCritical.toString();
    process.env.CT_FAIL_ON_HIGH = this.inputs.failOnHigh.toString();
    
    if (this.inputs.maxViolations > 0) {
      process.env.CT_MAX_VIOLATIONS = this.inputs.maxViolations.toString();
    }
  }

  private async importRepository(): Promise<string> {
    this.logger.step('Importing repository');
    this.logger.info(`📡 Repository URL: ${this.inputs.repositoryUrl}`);
    this.logger.info(`🌐 CodeThreat Server: ${this.inputs.serverUrl}`);

    // Skip pre-flight checks - they cause unnecessary errors
    // Network diagnostics will run only if actual operations fail

    const args = ['repo', 'import', this.inputs.repositoryUrl, '--no-auto-scan', '--format', 'json'];
    if (this.inputs.verbose) args.push('--verbose');

    try {
      const output = await this.execCLI(args);
      
      // Parse CLI output to get repository ID
      try {
        const result = JSON.parse(output.trim());
        const repositoryId = result.repository?.id || `repo-${Date.now()}`;
        this.logger.success(`✅ Repository imported successfully: ${repositoryId}`);
        this.logger.debug(`Repository details: ${JSON.stringify(result.repository, null, 2)}`);
        return repositoryId;
      } catch (parseError) {
        this.logger.error('Failed to parse repository import response');
        this.logger.error(`Raw CLI output: ${output}`);
        throw new Error(`Repository import parsing failed: ${parseError}`);
      }
    } catch (error) {
      // Only run detailed network diagnostics if operation fails
      this.logger.warning('Repository import failed - running network diagnostics...');
      await this.runDetailedNetworkDiagnostics();
      throw error;
    }
  }

  private async runScan(repositoryId: string): Promise<string> {
    this.logger.step(`Executing security scan (${this.inputs.scanTypes.join(', ')})`);
    
    if (this.inputs.waitForCompletion) {
      this.logger.info(`⏱️ Synchronous scan mode - waiting up to ${this.inputs.timeout} minutes for completion`);
      this.logger.info(`🔄 Scan progress will be checked every ${this.inputs.pollInterval} seconds`);
    } else {
      this.logger.info('🚀 Asynchronous scan mode - task will complete immediately after scan starts');
    }

    const args = [
      'scan', 'run', repositoryId,
      '--branch', this.inputs.branch,
      '--types', this.inputs.scanTypes.join(','),
      '--trigger', 'ci/cd',
      '--format', 'json'
    ];

    if (this.inputs.waitForCompletion) {
      args.push('--wait', '--timeout', (this.inputs.timeout * 60).toString(), '--poll-interval', this.inputs.pollInterval.toString());
    }

    if (this.inputs.verbose) args.push('--verbose');

          // Show real-time progress during scan execution
      let progressInterval: NodeJS.Timeout | null = null;
      if (this.inputs.waitForCompletion) {
        let progressCounter = 0;
        progressInterval = setInterval(() => {
          progressCounter++;
          const elapsed = progressCounter * this.inputs.pollInterval;
          const maxTime = this.inputs.timeout * 60;
          const percentage = Math.min(Math.round((elapsed / maxTime) * 100), 100);
          this.logger.realtime(`🔍 Scan in progress... (${elapsed}s elapsed, max: ${maxTime}s)`);
        }, this.inputs.pollInterval * 1000);
      }

    try {
      const output = await this.execCLI(args);
      
      if (progressInterval) {
        clearInterval(progressInterval);
      }
      
      // Parse CLI output to get scan ID
      try {
        const result = JSON.parse(output.trim());
        const scanId = result.scan?.id || `scan-${Date.now()}`;
        
        if (result.synchronous) {
          this.logger.success(`✅ Scan completed in ${result.duration || 'unknown'} seconds`);
          if (result.results) {
            this.logger.info(`📊 Violations found: ${result.results.total} (Critical: ${result.results.critical}, High: ${result.results.high})`);
          }
        } else {
          this.logger.info('🚀 Scan started asynchronously');
        }
        
        return scanId;
      } catch (parseError) {
        this.logger.warning('Failed to parse scan response, using fallback ID');
        const scanId = `azure-scan-${Date.now()}`;
        return scanId;
      }
    } catch (scanError) {
      if (progressInterval) {
        clearInterval(progressInterval);
      }
      throw scanError;
    }
  }

  /**
   * Quick server URL validation (no network tests)
   */
  private async checkNetworkConnectivity(): Promise<void> {
    // This method is kept for compatibility but does nothing
    // All network diagnostics are now run only after actual failures
    this.logger.debug('Network connectivity will be tested if operations fail');
  }

  /**
   * Run detailed network diagnostics only when needed (after failures)
   */
  private async runDetailedNetworkDiagnostics(): Promise<void> {
    this.logger.section('🔍 Detailed Network Diagnostics');
    
    try {
      const serverUrl = new URL(this.inputs.serverUrl);
      const hostname = serverUrl.hostname;
      const port = serverUrl.port || (serverUrl.protocol === 'https:' ? '443' : '80');
      
      this.logger.info(`🎯 Target Server: ${hostname}:${port}`);
      this.logger.info(`🔗 Protocol: ${serverUrl.protocol}`);

      // Test 1: DNS resolution
      await this.testDNSResolution(hostname);
      
      // Test 2: Port connectivity  
      await this.testPortConnectivity(hostname, port);
      
      // Skip HTTP test - causes false errors
      // Test 3: API endpoint (optional, non-failing)
      try {
        await this.testAPIEndpoint();
      } catch (apiError) {
        this.logger.debug('API health check not critical');
      }
      
    } catch (error) {
      this.logger.error(`Network diagnostics failed: ${error}`);
    }
  }

  private async testDNSResolution(hostname: string): Promise<void> {
    this.logger.step(`🔍 Testing DNS resolution for ${hostname}`);
    
    try {
      // Use nslookup for DNS testing (available on most systems)
      const dnsCommand = this.env.isWindows ? `nslookup ${hostname}` : `nslookup ${hostname}`;
      const result = await execAsync(dnsCommand, { timeout: 10000 });
      
      this.logger.success(`✅ DNS resolution successful for ${hostname}`);
      this.logger.debug(`DNS result: ${result.stdout.split('\n').slice(0, 3).join('\n')}`);
      
    } catch (error) {
      this.logger.error(`❌ DNS resolution failed for ${hostname}`);
      this.logger.error(`DNS Error: ${error}`);
      throw new Error(`DNS resolution failed for ${hostname}. Check if hostname is correct and DNS is accessible.`);
    }
  }

  private async testPortConnectivity(hostname: string, port: string): Promise<void> {
    this.logger.step(`🔍 Testing port connectivity to ${hostname}:${port}`);
    
    try {
      if (this.env.isWindows) {
        // Windows: Use Test-NetConnection PowerShell cmdlet
        const testCommand = `powershell -Command "Test-NetConnection -ComputerName '${hostname}' -Port ${port} -WarningAction SilentlyContinue | Select-Object -ExpandProperty TcpTestSucceeded"`;
        const result = await execAsync(testCommand, { timeout: 15000 });
        
        if (result.stdout.trim().toLowerCase() === 'true') {
          this.logger.success(`✅ Port ${port} is accessible on ${hostname}`);
        } else {
          throw new Error(`Port ${port} is not accessible`);
        }
      } else {
        // Linux/macOS: Use telnet or nc for port testing
        try {
          await execAsync(`timeout 5 bash -c "echo >/dev/tcp/${hostname}/${port}"`, { timeout: 8000 });
          this.logger.success(`✅ Port ${port} is accessible on ${hostname}`);
        } catch {
          // Fallback to nc (netcat)
          await execAsync(`nc -z -w5 ${hostname} ${port}`, { timeout: 8000 });
          this.logger.success(`✅ Port ${port} is accessible on ${hostname} (via nc)`);
        }
      }
      
    } catch (error) {
      this.logger.error(`❌ Port connectivity test failed for ${hostname}:${port}`);
      this.logger.error(`Port Error: ${error}`);
      this.logger.error('💡 This might indicate:');
      this.logger.error('   - Firewall blocking the port');
      this.logger.error('   - Corporate proxy configuration required');
      this.logger.error('   - Server is down or unreachable');
      this.logger.error('   - Network routing issues');
      throw new Error(`Port ${port} is not accessible on ${hostname}. Check firewall and network configuration.`);
    }
  }

  private async testHTTPConnectivity(serverUrl: string): Promise<void> {
    // Skip HTTP connectivity test - it's redundant and causes false errors
    // The actual CLI operations will fail if there are real connectivity issues
    this.logger.debug(`Skipping redundant HTTP test for ${serverUrl}`);
    this.logger.info('✅ Server URL format is valid');
  }

  private async testAPIEndpoint(): Promise<void> {
    this.logger.step('🔍 Testing CodeThreat API endpoint connectivity');
    
    const apiHealthUrl = `${this.inputs.serverUrl}/api/v1/health`;
    this.logger.info(`🎯 API Health Check: ${apiHealthUrl}`);
    
    try {
      const curlCommand = this.env.isWindows
        ? `curl.exe -s -o /dev/null -w "%{http_code}" --max-time 10 "${apiHealthUrl}"`
        : `curl -s -o /dev/null -w "%{http_code}" --max-time 10 "${apiHealthUrl}"`;
        
      const result = await execAsync(curlCommand, { timeout: 15000 });
      const httpCode = result.stdout.trim();
      
      this.logger.info(`🏥 API Health Response: ${httpCode}`);
      
      if (httpCode === '200') {
        this.logger.success('✅ CodeThreat API is accessible and healthy');
      } else if (httpCode === '404') {
        this.logger.warning('⚠️ API health endpoint not found (older server version?)');
      } else {
        this.logger.warning(`⚠️ API health check returned: ${httpCode}`);
      }
      
    } catch (error) {
      this.logger.warning(`⚠️ API health check failed: ${error}`);
      this.logger.info('ℹ️ This might be normal for older server versions');
    }
  }

  private async diagnoseProxyConfiguration(): Promise<void> {
    this.logger.section('🔍 Proxy Configuration Diagnostics');
    
    // Check common proxy environment variables
    const proxyVars = ['HTTP_PROXY', 'HTTPS_PROXY', 'http_proxy', 'https_proxy', 'NO_PROXY', 'no_proxy'];
    let proxyConfigFound = false;
    
    for (const proxyVar of proxyVars) {
      const value = process.env[proxyVar];
      if (value) {
        this.logger.info(`🔧 ${proxyVar}: ${value}`);
        proxyConfigFound = true;
      }
    }
    
    if (!proxyConfigFound) {
      this.logger.info('ℹ️ No proxy environment variables detected');
    }
    
    // Check Azure DevOps agent proxy configuration
    const agentProxyUrl = process.env.VSTS_HTTP_PROXY || process.env.AGENT_PROXYURL;
    if (agentProxyUrl) {
      this.logger.info(`🔧 Azure DevOps Agent Proxy: ${agentProxyUrl}`);
    }
    
    // Test proxy connectivity if configured
    if (proxyConfigFound || agentProxyUrl) {
      this.logger.info('💡 Proxy detected - testing proxy connectivity...');
      try {
        // Test if proxy allows external connections
        await execAsync('curl -s --max-time 5 --proxy-insecure http://httpbin.org/ip', { timeout: 8000 });
        this.logger.success('✅ Proxy connectivity test passed');
      } catch (proxyError) {
        this.logger.error(`❌ Proxy connectivity test failed: ${proxyError}`);
        this.logger.error('💡 Proxy configuration issues detected:');
        this.logger.error('   - Proxy might be blocking external connections');
        this.logger.error('   - CodeThreat server URL might need to be whitelisted');
        this.logger.error('   - Corporate firewall might be blocking HTTPS traffic');
      }
    }
  }

  private async diagnoseNetworkError(error: unknown, operation: string): Promise<void> {
    this.logger.section(`🚨 Network Error Analysis for ${operation}`);
    
    const errorMessage = error instanceof Error ? error.message : String(error);
    this.logger.error(`Operation: ${operation}`);
    this.logger.error(`Error: ${errorMessage}`);
    
    // Analyze error patterns for specific network issues
    if (errorMessage.includes('ENOTFOUND') || errorMessage.includes('getaddrinfo')) {
      this.logger.error('🔍 DNS Resolution Error Detected');
      this.logger.error('💡 Possible causes:');
      this.logger.error('   - Server hostname is incorrect');
      this.logger.error('   - DNS server cannot resolve the hostname');
      this.logger.error('   - Corporate DNS filtering is blocking the domain');
      this.logger.error('   - VPN or network routing issues');
      
      // Additional DNS diagnostics
      try {
        const hostname = new URL(this.inputs.serverUrl).hostname;
        this.logger.info(`🔍 Additional DNS diagnostics for ${hostname}:`);
        
        // Try alternative DNS servers
        const dnsServers = ['8.8.8.8', '1.1.1.1', '208.67.222.222'];
        for (const dnsServer of dnsServers) {
          try {
            if (this.env.isWindows) {
              await execAsync(`nslookup ${hostname} ${dnsServer}`, { timeout: 5000 });
            } else {
              await execAsync(`dig @${dnsServer} ${hostname}`, { timeout: 5000 });
            }
            this.logger.info(`✅ DNS resolution via ${dnsServer}: Success`);
          } catch {
            this.logger.warning(`❌ DNS resolution via ${dnsServer}: Failed`);
          }
        }
      } catch (dnsError) {
        this.logger.debug(`DNS diagnostics failed: ${dnsError}`);
      }
      
    } else if (errorMessage.includes('ECONNREFUSED') || errorMessage.includes('Connection refused')) {
      this.logger.error('🔍 Connection Refused Error Detected');
      this.logger.error('💡 Possible causes:');
      this.logger.error('   - Server is down or not running');
      this.logger.error('   - Wrong port number in server URL');
      this.logger.error('   - Firewall blocking the connection');
      this.logger.error('   - Server is not accepting connections from this IP');
      
    } else if (errorMessage.includes('ETIMEDOUT') || errorMessage.includes('timeout')) {
      this.logger.error('🔍 Connection Timeout Error Detected');
      this.logger.error('💡 Possible causes:');
      this.logger.error('   - Network latency is too high');
      this.logger.error('   - Firewall is silently dropping packets');
      this.logger.error('   - Server is overloaded and responding slowly');
      this.logger.error('   - Corporate proxy is causing delays');
      
    } else if (errorMessage.includes('ECONNRESET') || errorMessage.includes('Connection reset')) {
      this.logger.error('🔍 Connection Reset Error Detected');
      this.logger.error('💡 Possible causes:');
      this.logger.error('   - Server forcibly closed the connection');
      this.logger.error('   - Load balancer or proxy issues');
      this.logger.error('   - SSL/TLS handshake problems');
      this.logger.error('   - Server capacity or rate limiting');
      
    } else if (errorMessage.includes('certificate') || errorMessage.includes('SSL') || errorMessage.includes('TLS')) {
      this.logger.error('🔍 SSL/TLS Certificate Error Detected');
      this.logger.error('💡 Possible causes:');
      this.logger.error('   - Self-signed or invalid SSL certificate');
      this.logger.error('   - Corporate firewall intercepting HTTPS traffic');
      this.logger.error('   - Certificate authority not trusted');
      this.logger.error('   - SSL/TLS version mismatch');
      
    } else if (errorMessage.includes('401') || errorMessage.includes('Unauthorized')) {
      this.logger.error('🔍 Authentication Error Detected');
      this.logger.error('💡 Possible causes:');
      this.logger.error('   - Invalid or expired API key');
      this.logger.error('   - API key lacks required permissions');
      this.logger.error('   - Organization access restrictions');
      this.logger.error('   - Server authentication configuration issues');
      
    } else if (errorMessage.includes('403') || errorMessage.includes('Forbidden')) {
      this.logger.error('🔍 Authorization Error Detected');
      this.logger.error('💡 Possible causes:');
      this.logger.error('   - API key lacks required permissions for this operation');
      this.logger.error('   - IP address is not whitelisted');
      this.logger.error('   - Organization-level access restrictions');
      this.logger.error('   - Feature not available in your plan');
      
    } else if (errorMessage.includes('500') || errorMessage.includes('Internal Server Error')) {
      this.logger.error('🔍 Server Error Detected');
      this.logger.error('💡 Possible causes:');
      this.logger.error('   - CodeThreat server is experiencing issues');
      this.logger.error('   - Database connectivity problems on server');
      this.logger.error('   - Server overload or capacity issues');
      this.logger.error('   - Recent server deployment or maintenance');
      
    } else if (errorMessage.includes('proxy') || errorMessage.includes('PROXY')) {
      this.logger.error('🔍 Proxy Error Detected');
      this.logger.error('💡 Possible causes:');
      this.logger.error('   - Corporate proxy authentication required');
      this.logger.error('   - Proxy configuration incorrect');
      this.logger.error('   - CodeThreat server not whitelisted in proxy');
      this.logger.error('   - Proxy timeout or capacity issues');
    }
    
    // Log environment context for debugging
    this.logger.info('🌍 Network Environment Context:');
    this.logger.info(`   Agent Type: ${this.env.agentType}`);
    this.logger.info(`   Platform: ${this.env.platform} (${this.env.architecture})`);
    this.logger.info(`   Internet Access: ${this.env.hasInternet}`);
    
    // Log network-related environment variables
    const networkEnvVars = ['HTTP_PROXY', 'HTTPS_PROXY', 'NO_PROXY', 'VSTS_HTTP_PROXY', 'AGENT_PROXYURL'];
    for (const envVar of networkEnvVars) {
      const value = process.env[envVar];
      if (value) {
        this.logger.info(`   ${envVar}: ${value}`);
      }
    }
  }

  private async exportResults(scanId: string): Promise<any> {
    this.logger.step('Exporting scan results');

    const outputPath = path.resolve(this.inputs.outputFile);
    const args = [
      'scan', 'results', scanId,
      '--format', this.inputs.outputFormat,
      '--output', outputPath
    ];

    if (this.inputs.verbose) args.push('--verbose');

    const output = await this.execCLI(args);
    
    // Verify file was created
    if (!fs.existsSync(outputPath)) {
      throw new Error(`Results file not created: ${outputPath}`);
    }

    this.logger.success(`Results exported to: ${outputPath}`);
    
    // Try to parse summary from CLI output
    let results = {
      total: 0,
      critical: 0,
      high: 0,
      medium: 0,
      low: 0,
      securityScore: undefined as number | undefined
    };

    // Parse CLI output for summary
    try {
      if (output.includes('Total Violations:')) {
        const lines = output.split('\n');
        for (const line of lines) {
          if (line.includes('Total Violations:')) {
            results.total = parseInt(line.match(/\d+/)?.[0] || '0');
          } else if (line.includes('Critical:')) {
            results.critical = parseInt(line.match(/\d+/)?.[0] || '0');
          } else if (line.includes('High:')) {
            results.high = parseInt(line.match(/\d+/)?.[0] || '0');
          } else if (line.includes('Medium:')) {
            results.medium = parseInt(line.match(/\d+/)?.[0] || '0');
          } else if (line.includes('Low:')) {
            results.low = parseInt(line.match(/\d+/)?.[0] || '0');
          } else if (line.includes('Security Score:')) {
            results.securityScore = parseInt(line.match(/\d+/)?.[0] || '0');
          }
        }
      }
    } catch (parseError) {
      this.logger.warning('Could not parse violation summary from CLI output');
    }
    
    return results;
  }

  private async execCLI(args: string[]): Promise<string> {
    return new Promise((resolve, reject) => {
      let actualCommand = this.cliPath;
      let actualArgs = args;
      
      // Windows path handling
      if (this.env.isWindows && actualCommand.includes('\\')) {
        actualCommand = `"${path.resolve(actualCommand)}"`;
      }
      
      this.logger.debug(`Executing CLI: ${actualCommand} ${actualArgs.join(' ')}`);
      
      const child = spawn(actualCommand, actualArgs, {
        stdio: ['pipe', 'pipe', 'pipe'],
        env: process.env,
        shell: true, // Always use shell for maximum compatibility
        cwd: process.cwd()
      });

      let stdout = '';
      let stderr = '';

      child.stdout?.on('data', (data) => {
        stdout += data.toString();
        if (this.inputs.verbose) {
          console.log(data.toString());
        }
      });

      child.stderr?.on('data', (data) => {
        stderr += data.toString();
        if (this.inputs.verbose) {
          console.log(data.toString());
        }
      });

      child.on('close', (code) => {
        if (code === 0) {
          resolve(stdout);
        } else {
          // Detailed error with command info
          const errorDetails = [
            `Command: ${actualCommand} ${actualArgs.join(' ')}`,
            `Exit Code: ${code}`,
            `Stdout: ${stdout.trim()}`,
            `Stderr: ${stderr.trim()}`,
            `Working Directory: ${process.cwd()}`,
            `Platform: ${os.platform()} ${os.arch()}`
          ].filter(line => line.split(': ')[1]).join('\n');
          
          reject(new Error(`CLI command failed with exit code ${code}\n${errorDetails}`));
        }
      });

      child.on('error', (error) => {
        // Detailed spawn error with environment info
        const errorDetails = [
          `Command: ${actualCommand}`,
          `Arguments: ${actualArgs.join(' ')}`,
          `Error: ${error.message}`,
          `Working Directory: ${process.cwd()}`,
          `Platform: ${os.platform()} ${os.arch()}`,
          `Shell: ${os.platform() === 'win32' ? 'true' : 'false'}`
        ].join('\n');
        
        reject(new Error(`CLI execution failed - spawn error\n${errorDetails}`));
      });
    });
  }

  /**
   * Execute command with real-time output streaming (for long-running operations like npm install)
   */
  private async execCommandRealTime(command: string, args: string[], options?: { timeout?: number; env?: any }): Promise<string> {
    return new Promise((resolve, reject) => {
      this.logger.debug(`Executing real-time: ${command} ${args.join(' ')}`);
      
      const child = spawn(command, args, {
        stdio: ['pipe', 'pipe', 'pipe'],
        env: options?.env || process.env,
        shell: os.platform() === 'win32'
      });

      let stdout = '';
      let stderr = '';
      let lastOutput = Date.now();

      // Stream stdout in real-time
      child.stdout?.on('data', (data) => {
        const output = data.toString();
        stdout += output;
        lastOutput = Date.now();
        
        // Show npm progress in real-time - immediately flush to console
        const lines = output.split('\n').filter(line => line.trim());
        for (const line of lines) {
          if (line.includes('npm') || line.includes('added') || line.includes('changed') || line.includes('audited')) {
            // Show important npm messages immediately
            this.logger.realtime(`📦 ${line.trim()}`);
          } else if (line.includes('WARN')) {
            this.logger.warning(line.trim());
          } else if (this.inputs?.verbose) {
            this.logger.debug(line.trim());
          }
        }
      });

      // Stream stderr in real-time  
      child.stderr?.on('data', (data) => {
        const output = data.toString();
        stderr += output;
        lastOutput = Date.now();
        
        // Show npm stderr messages immediately
        const lines = output.split('\n').filter(line => line.trim());
        for (const line of lines) {
          if (line.includes('npm')) {
            if (line.includes('ERR')) {
              this.logger.error(line.trim());
            } else if (line.includes('WARN')) {
              this.logger.warning(line.trim());
            } else {
              this.logger.realtime(`📦 ${line.trim()}`);
            }
          }
        }
      });

      // Timeout handling
      let timeoutId: NodeJS.Timeout | null = null;
      if (options?.timeout) {
        timeoutId = setTimeout(() => {
          child.kill();
          reject(new Error(`Command timeout after ${options.timeout}ms`));
        }, options.timeout);
      }

      child.on('close', (code) => {
        if (timeoutId) clearTimeout(timeoutId);
        
        if (code === 0) {
          resolve(stdout);
        } else {
          reject(new Error(`Command failed with exit code ${code}: ${stderr || stdout}`));
        }
      });

      child.on('error', (error) => {
        if (timeoutId) clearTimeout(timeoutId);
        reject(new Error(`Command execution failed: ${error.message}`));
      });
    });
  }

  private setOutputs(repositoryId: string, scanId: string, results: any): void {
    // Set standard pipeline variables
    this.setVariable('CodeThreat.ScanId', scanId);
    this.setVariable('CodeThreat.RepositoryId', repositoryId);
    this.setVariable('CodeThreat.ViolationCount', results.total.toString());
    this.setVariable('CodeThreat.CriticalCount', results.critical.toString());
    this.setVariable('CodeThreat.HighCount', results.high.toString());
    this.setVariable('CodeThreat.SecurityScore', results.securityScore?.toString() || '');
    this.setVariable('CodeThreat.ResultsFile', this.inputs.outputFile);
    this.setVariable('CodeThreat.Success', 'true');
    
    // Create detailed results data for custom tab
    this.createResultsTabData(repositoryId, scanId, results);
  }

  private createResultsTabData(repositoryId: string, scanId: string, results: any): void {
    try {
      const tabData = {
        scanId: scanId,
        repositoryId: repositoryId,
        repositoryName: process.env.BUILD_REPOSITORY_NAME || 'Unknown',
        branch: this.inputs.branch,
        scanTypes: this.inputs.scanTypes,
        duration: results.duration || null,
        totalViolations: results.total || 0,
        criticalCount: results.critical || 0,
        highCount: results.high || 0,
        mediumCount: results.medium || 0,
        lowCount: results.low || 0,
        securityScore: results.securityScore || null,
        resultsFile: this.inputs.outputFile,
        dashboardUrl: this.generateScanUrl(scanId),
        timestamp: new Date().toISOString(),
        buildId: process.env.BUILD_BUILDID,
        buildNumber: process.env.BUILD_BUILDNUMBER,
        projectName: process.env.SYSTEM_TEAMPROJECT,
        agentName: process.env.AGENT_NAME,
        scanConfiguration: {
          waitForCompletion: this.inputs.waitForCompletion,
          timeout: this.inputs.timeout,
          pollInterval: this.inputs.pollInterval,
          outputFormat: this.inputs.outputFormat,
          failOnCritical: this.inputs.failOnCritical,
          failOnHigh: this.inputs.failOnHigh,
          maxViolations: this.inputs.maxViolations
        }
      };

      // Save results data as a JSON file that the tab can read
      const tabDataPath = path.join(process.cwd(), 'codethreat-tab-data.json');
      fs.writeFileSync(tabDataPath, JSON.stringify(tabData, null, 2));
      
      this.logger.debug(`Results tab data saved to: ${tabDataPath}`);
      
      // Also set as pipeline variable for tab access
      this.setVariable('CodeThreat.TabData', JSON.stringify(tabData));
      
    } catch (error) {
      this.logger.warning(`Failed to create results tab data: ${error}`);
    }
  }

  private generateScanUrl(scanId: string): string {
    const baseUrl = this.inputs.serverUrl.replace('/api', '').replace('api.', 'app.');
    
    if (this.inputs.organizationName) {
      return `${baseUrl}/${this.inputs.organizationName}/scans/${scanId}`;
    }
    
    return `${baseUrl}/scans/${scanId}`;
  }

  private setVariable(name: string, value: string): void {
    console.log(`##vso[task.setvariable variable=${name}]${value}`);
  }

  private checkFailureConditions(results: any): void {
    if (this.inputs.failOnCritical && results.critical > 0) {
      throw new Error(`Build failed: ${results.critical} critical vulnerabilities found`);
    }

    if (this.inputs.failOnHigh && results.high > 0) {
      throw new Error(`Build failed: ${results.high} high severity vulnerabilities found`);
    }

    if (this.inputs.maxViolations > 0 && results.total > this.inputs.maxViolations) {
      throw new Error(`Build failed: ${results.total} violations exceed maximum allowed (${this.inputs.maxViolations})`);
    }

    // Log success conditions
    if (results.critical === 0) {
      this.logger.info('✅ No critical vulnerabilities found');
    }

    if (results.high === 0 || !this.inputs.failOnHigh) {
      this.logger.info(`✅ High severity check passed (${results.high} found, fail-on-high: ${this.inputs.failOnHigh})`);
    }

    if (this.inputs.maxViolations > 0) {
      this.logger.info(`✅ Violation count check passed (${results.total}/${this.inputs.maxViolations})`);
    }
  }
}

// Execute the universal task
const task = new UniversalTaskRunner();
task.run().catch((error) => {
  console.log(`##vso[task.logissue type=error]${error.message}`);
  process.exit(1);
});
