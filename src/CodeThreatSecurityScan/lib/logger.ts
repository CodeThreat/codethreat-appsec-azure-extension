import * as tl from 'azure-pipelines-task-lib/task';

export class Logger {
  private groupStack: string[] = [];
  private verbose: boolean;

  constructor(verbose: boolean = false) {
    this.verbose = verbose;
  }

  /**
   * Start a collapsible log group
   */
  startGroup(name: string): void {
    this.groupStack.push(name);
    console.log(`##[group]${name}`);
  }

  /**
   * End the current log group
   */
  endGroup(): void {
    if (this.groupStack.length > 0) {
      this.groupStack.pop();
      console.log('##[endgroup]');
    }
  }

  /**
   * Log an informational message
   */
  info(message: string, metadata?: any): void {
    // Use tl.debug for real-time logging in Azure DevOps
    tl.debug(`ℹ️ ${message}`);
    console.log(`ℹ️ ${message}`);
    if (metadata && this.isVerbose()) {
      const details = `   Details: ${JSON.stringify(metadata, null, 2)}`;
      tl.debug(details);
      console.log(details);
    }
  }

  /**
   * Log a step in the process
   */
  step(title: string, message?: string): void {
    const logMessage = message ? `🔄 ${title}: ${message}` : `🔄 ${title}`;
    tl.debug(logMessage);
    console.log(logMessage);
  }

  /**
   * Log a success message
   */
  success(title: string, message?: string): void {
    const logMessage = message ? `✅ ${title}: ${message}` : `✅ ${title}`;
    tl.debug(logMessage);
    console.log(logMessage);
  }

  /**
   * Log a warning message
   */
  warning(message: string, metadata?: any): void {
    tl.warning(`⚠️ ${message}`);
    if (metadata && this.isVerbose()) {
      console.log(`   Details: ${JSON.stringify(metadata, null, 2)}`);
    }
  }

  /**
   * Log an error message
   */
  error(message: string, metadata?: any): void {
    tl.error(`❌ ${message}`);
    if (metadata) {
      console.log(`   Error Details: ${JSON.stringify(metadata, null, 2)}`);
    }
  }

  /**
   * Log a debug message (only in verbose mode)
   */
  debug(message: string, metadata?: any): void {
    if (this.isVerbose()) {
      console.log(`🔍 DEBUG: ${message}`);
      if (metadata) {
        console.log(`   Debug Details: ${JSON.stringify(metadata, null, 2)}`);
      }
    }
  }

  /**
   * Check if verbose logging is enabled
   */
  private isVerbose(): boolean {
    return this.verbose || process.env.SYSTEM_DEBUG === 'true';
  }
}
