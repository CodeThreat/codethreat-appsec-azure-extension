import * as tl from 'azure-pipelines-task-lib/task';
import * as tr from 'azure-pipelines-task-lib/toolrunner';
import * as fs from 'fs';
import * as path from 'path';
import * as os from 'os';
import { Logger } from './logger';

export class CLIInstaller {
  private logger: Logger;
  private cliVersion: string;

  constructor(logger: Logger, cliVersion: string = 'latest') {
    this.logger = logger;
    this.cliVersion = cliVersion;
  }

  /**
   * Install CodeThreat CLI
   * Supports both npm package and binary distribution for on-premises environments
   */
  async installCLI(): Promise<string> {
    try {
      this.logger.step('CLI Installation', 'Installing CodeThreat CLI');

      // Try npm installation first (preferred for most environments)
      try {
        const npmCLI = await this.installViaNodeJS();
        if (npmCLI) {
          this.logger.success('CLI Installation', 'Installed via Node.js/npm');
          return npmCLI;
        }
      } catch (error) {
        this.logger.warning('npm installation failed, trying alternative methods');
        this.logger.debug('npm error', { error: error instanceof Error ? error.message : 'Unknown error' });
      }

      // Fallback to binary download (for on-premises or restricted environments)
      const binaryCLI = await this.installViaBinary();
      this.logger.success('CLI Installation', 'Installed via binary download');
      return binaryCLI;

    } catch (error) {
      throw new Error(`CLI installation failed: ${error instanceof Error ? error.message : 'Unknown error'}`);
    }
  }

  /**
   * Install CLI via Node.js and npm
   */
  private async installViaNodeJS(): Promise<string | null> {
    try {
      // Check if Node.js is available
      const nodeRunner = tl.tool(tl.which('node', false) || 'node');
      nodeRunner.arg(['--version']);
      
      const nodeResult = await nodeRunner.exec();

      if (nodeResult !== 0) {
        throw new Error('Node.js not available');
      }

      this.logger.debug('Node.js detected');

      // Install CLI via npm
      this.logger.step('Installing via npm');
      
      const npmRunner = tl.tool(tl.which('npm', false) || 'npm');
      npmRunner.arg(['install', '-g', `@codethreat/appsec-cli@${this.cliVersion}`]);

      const npmResult = await npmRunner.exec();
      if (npmResult !== 0) {
        throw new Error('npm installation failed');
      }
      
      // Find CLI path
      const whichRunner = tl.tool(tl.which('which', false) || 'where');
      whichRunner.arg(['codethreat']);
      
      const whichResult = await whichRunner.exec();

      if (whichResult !== 0) {
        throw new Error('CLI not found after installation');
      }

      // Return the expected CLI path
      return 'codethreat';

    } catch (error) {
      this.logger.debug('Node.js installation failed', { error: error instanceof Error ? error.message : 'Unknown error' });
      return null;
    }
  }

  /**
   * Install CLI via binary download (for on-premises environments)
   */
  private async installViaBinary(): Promise<string> {
    const platform = this.detectPlatform();
    const architecture = this.detectArchitecture();
    
    this.logger.step('Binary Installation', `Platform: ${platform}, Architecture: ${architecture}`);

    // Download binary for the current platform/architecture
    const binaryUrl = this.getBinaryDownloadUrl(platform, architecture);
    const tempDir = tl.getVariable('Agent.TempDirectory') || os.tmpdir();
    const binaryName = `codethreat-${platform}-${architecture}${platform === 'windows' ? '.exe' : ''}`;
    const binaryPath = path.join(tempDir, binaryName);
    
    // Download binary using curl or wget
    const downloadRunner = tl.tool(tl.which('curl', false) || 'curl');
    downloadRunner.arg(['-L', '-o', binaryPath, binaryUrl]);
    
    const downloadResult = await downloadRunner.exec();
    if (downloadResult !== 0) {
      throw new Error('Binary download failed');
    }
    
    // Make binary executable (Unix systems)
    if (platform !== 'windows') {
      const chmodRunner = tl.tool('chmod');
      chmodRunner.arg(['+x', binaryPath]);
      await chmodRunner.exec();
    }
    
    // Create a symlink or copy to a standard location
    const cliPath = path.join(tempDir, 'codethreat' + (platform === 'windows' ? '.exe' : ''));
    if (platform === 'windows') {
      fs.copyFileSync(binaryPath, cliPath);
    } else {
      fs.symlinkSync(binaryPath, cliPath);
    }
    
    return cliPath;
  }

  /**
   * Detect current platform
   */
  private detectPlatform(): string {
    const platform = os.platform();
    switch (platform) {
      case 'linux': return 'linux';
      case 'darwin': return 'darwin';
      case 'win32': return 'windows';
      default:
        throw new Error(`Unsupported platform: ${platform}`);
    }
  }

  /**
   * Detect current architecture
   */
  private detectArchitecture(): string {
    const arch = os.arch();
    switch (arch) {
      case 'x64': return 'amd64';
      case 'arm64': return 'arm64';
      case 'arm': return 'arm64'; // Fallback ARM to ARM64
      default:
        this.logger.warning(`Unknown architecture: ${arch}, defaulting to amd64`);
        return 'amd64';
    }
  }

  /**
   * Get binary download URL for platform/architecture
   */
  private getBinaryDownloadUrl(platform: string, architecture: string): string {
    const baseUrl = tl.getVariable('CODETHREAT_CLI_RELEASES_URL') || 'https://github.com/CodeThreat/codethreat-appsec-cli/releases';
    const version = this.cliVersion === 'latest' ? 'latest' : `v${this.cliVersion}`;
    
    // Binary naming convention: codethreat-{platform}-{arch}
    const binaryName = `codethreat-${platform}-${architecture}${platform === 'windows' ? '.exe' : ''}`;
    
    return `${baseUrl}/download/${version}/${binaryName}`;
  }
}
