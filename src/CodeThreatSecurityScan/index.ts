import * as tl from 'azure-pipelines-task-lib/task';
import * as tr from 'azure-pipelines-task-lib/toolrunner';
import { CodeThreatTask } from './lib/codethreat-task';
import { TaskInputs } from './lib/task-inputs';
import { Logger } from './lib/logger';

async function run(): Promise<void> {
  try {
    const logger = new Logger();
    
    logger.info('🚀 Starting CodeThreat Security Scan');
    logger.info(`Repository: ${tl.getVariable('Build.Repository.Name')}`);
    logger.info(`Branch: ${tl.getVariable('Build.SourceBranchName')}`);
    logger.info(`Build ID: ${tl.getVariable('Build.BuildId')}`);

    // Parse and validate inputs
    const inputs = TaskInputs.parse();
    logger.debug('Task inputs parsed', { inputs: { ...inputs, apiKey: '***' } });

    // Execute CodeThreat security scan
    const task = new CodeThreatTask(inputs, logger);
    const results = await task.execute();

    // Set task outputs
    tl.setVariable('CodeThreat.ScanId', results.scanId);
    tl.setVariable('CodeThreat.RepositoryId', results.repositoryId);
    tl.setVariable('CodeThreat.ViolationCount', results.violationCount.toString());
    tl.setVariable('CodeThreat.CriticalCount', results.criticalCount.toString());
    tl.setVariable('CodeThreat.HighCount', results.highCount.toString());
    tl.setVariable('CodeThreat.SecurityScore', results.securityScore?.toString() || '');
    tl.setVariable('CodeThreat.ScanUrl', results.scanUrl || '');
    tl.setVariable('CodeThreat.ResultsFile', results.resultsFile);

    // Log summary
    logger.info('✅ CodeThreat Security Scan completed successfully');
    logger.info(`📊 Results: ${results.violationCount} violations (Critical: ${results.criticalCount}, High: ${results.highCount})`);
    
    if (results.securityScore !== undefined) {
      logger.info(`🎯 Security Score: ${results.securityScore}/100`);
    }

    if (results.scanUrl) {
      logger.info(`🔗 View Results: ${results.scanUrl}`);
    }

    logger.info(`📄 Results saved to: ${results.resultsFile}`);

  } catch (error) {
    const errorMessage = error instanceof Error ? error.message : 'Unknown error occurred';
    
    tl.error(`❌ CodeThreat Security Scan failed: ${errorMessage}`);
    
    // Set error outputs
    tl.setVariable('CodeThreat.Error', errorMessage);
    tl.setVariable('CodeThreat.Success', 'false');
    
    // Fail the task
    tl.setResult(tl.TaskResult.Failed, errorMessage);
  }
}

// Execute the task
run();
