import * as tl from 'azure-pipelines-task-lib/task';
import { TaskInputs } from '../lib/task-inputs';

// Mock azure-pipelines-task-lib
jest.mock('azure-pipelines-task-lib/task');
const mockTl = tl as jest.Mocked<typeof tl>;

describe('TaskInputs', () => {
  beforeEach(() => {
    jest.clearAllMocks();
    
    // Set up default mock values
    mockTl.getInput.mockImplementation((name: string, required?: boolean) => {
      const defaults: Record<string, string> = {
        'apiKey': 'test-api-key',
        'serverUrl': 'https://app.codethreat.com',
        'scanTypes': 'sast,sca,secrets',
        'timeout': '30',
        'pollInterval': '10',
        'outputFormat': 'json',
        'outputFile': 'results.json',
        'maxViolations': '0',
        'cliVersion': 'latest'
      };
      
      return defaults[name] || '';
    });

    mockTl.getBoolInput.mockImplementation((name: string) => {
      const defaults: Record<string, boolean> = {
        'waitForCompletion': true,
        'failOnCritical': true,
        'failOnHigh': false,
        'skipImport': false,
        'verbose': false
      };
      
      return defaults[name] ?? false;
    });

    mockTl.getVariable.mockImplementation((name: string) => {
      const variables: Record<string, string> = {
        'Build.Repository.Uri': 'https://github.com/test/repo.git',
        'Build.SourceBranchName': 'main'
      };
      
      return variables[name] || '';
    });
  });

  describe('parse', () => {
    it('should parse valid inputs successfully', () => {
      const inputs = TaskInputs.parse();
      
      expect(inputs.apiKey).toBe('test-api-key');
      expect(inputs.serverUrl).toBe('https://app.codethreat.com');
      expect(inputs.scanTypes).toEqual(['sast', 'sca', 'secrets']);
      expect(inputs.waitForCompletion).toBe(true);
      expect(inputs.timeout).toBe(30);
      expect(inputs.pollInterval).toBe(10);
      expect(inputs.outputFormat).toBe('json');
      expect(inputs.outputFile).toBe('results.json');
      expect(inputs.failOnCritical).toBe(true);
      expect(inputs.failOnHigh).toBe(false);
      expect(inputs.maxViolations).toBe(0);
      expect(inputs.skipImport).toBe(false);
      expect(inputs.cliVersion).toBe('latest');
      expect(inputs.verbose).toBe(false);
    });

    it('should throw error for missing API key', () => {
      mockTl.getInput.mockImplementation((name: string) => {
        if (name === 'apiKey') return '';
        return 'default-value';
      });

      expect(() => TaskInputs.parse()).toThrow('API key is required');
    });

    it('should throw error for invalid server URL', () => {
      mockTl.getInput.mockImplementation((name: string) => {
        if (name === 'serverUrl') return 'invalid-url';
        if (name === 'apiKey') return 'test-key';
        return 'default-value';
      });

      expect(() => TaskInputs.parse()).toThrow('Invalid server URL');
    });

    it('should throw error for invalid timeout', () => {
      mockTl.getInput.mockImplementation((name: string) => {
        if (name === 'timeout') return '150'; // > 120
        if (name === 'apiKey') return 'test-key';
        return 'default-value';
      });

      expect(() => TaskInputs.parse()).toThrow('Timeout must be between 1 and 120 minutes');
    });

    it('should throw error for invalid poll interval', () => {
      mockTl.getInput.mockImplementation((name: string) => {
        if (name === 'pollInterval') return '3'; // < 5
        if (name === 'apiKey') return 'test-key';
        return 'default-value';
      });

      expect(() => TaskInputs.parse()).toThrow('Poll interval must be between 5 and 60 seconds');
    });

    it('should use build variables for repository and branch', () => {
      mockTl.getInput.mockImplementation((name: string) => {
        if (name === 'repositoryUrl') return ''; // Not provided
        if (name === 'branch') return ''; // Not provided
        if (name === 'apiKey') return 'test-key';
        return 'default-value';
      });

      const inputs = TaskInputs.parse();
      
      expect(inputs.repositoryUrl).toBe('https://github.com/test/repo.git');
      expect(inputs.branch).toBe('main');
    });
  });
});
