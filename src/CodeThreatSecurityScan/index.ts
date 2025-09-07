/**
 * CodeThreat Security Scan Task for Azure DevOps
 * Uses CLI as a dependency instead of external installation
 */

import { TaskInputs } from './lib/task-inputs';
import { Logger } from './lib/logger';
import { CodeThreatTask } from './lib/codethreat-task';

async function run(): Promise<void> {
  try {
    // Initialize logger
    const logger = new Logger(process.env.SYSTEM_DEBUG === 'true');
    
    logger.info('🚀 Starting CodeThreat Security Scan');
    logger.info(`Repository: ${process.env.BUILD_REPOSITORY_NAME || 'Unknown'}`);
    logger.info(`Agent: ${process.env.AGENT_NAME || 'Unknown'}`);

    // Parse task inputs
    const inputs = TaskInputs.fromEnvironment();
    
    // Initialize and execute task
    const task = new CodeThreatTask(inputs, logger);
    const results = await task.execute();

    logger.success('CodeThreat Security Scan completed successfully');
    logger.info(`Scan ID: ${results.scanId}`);
    logger.info(`Violations found: ${results.violationCount}`);
    
    // Exit successfully
    process.exit(0);

  } catch (error) {
    const errorMessage = error instanceof Error ? error.message : 'Unknown error occurred';
    
    console.log(`##vso[task.logissue type=error]❌ Task Failed: ${errorMessage}`);
    console.log(`##vso[task.setvariable variable=CodeThreat.Success]false`);
    console.log(`##vso[task.setvariable variable=CodeThreat.Error]${errorMessage}`);
    
    // Exit with error
    process.exit(1);
  }
}

// Execute the task
run();