# Contributing to CodeThreat Azure DevOps Extension

Thank you for your interest in contributing to the CodeThreat Azure DevOps Extension! This document provides guidelines for contributing to the project.

## 🚀 Getting Started

### Prerequisites

- **Node.js** 16+ and npm
- **TypeScript** knowledge
- **Azure DevOps** experience
- **tfx-cli** for extension packaging

### Development Setup

1. **Clone the repository**
   ```bash
   git clone https://github.com/CodeThreat/codethreat-azure-extension.git
   cd codethreat-azure-extension
   ```

2. **Install dependencies**
   ```bash
   npm install
   ```

3. **Build the extension**
   ```bash
   npm run build
   ```

4. **Run tests**
   ```bash
   npm test
   ```

## 🏗️ Development Workflow

### Project Structure

```
codethreat-azure-extension/
├── src/
│   └── CodeThreatSecurityScan/
│       ├── index.ts                 # Main task entry point
│       ├── task.json               # Task definition
│       └── lib/
│           ├── codethreat-task.ts  # Core task logic
│           ├── task-inputs.ts      # Input parsing and validation
│           ├── logger.ts           # Logging utilities
│           └── cli-installer.ts    # CLI installation logic
├── examples/                       # Usage examples
├── images/                        # Extension icons and assets
├── dist/                          # Built extension files
├── vss-extension.json             # Extension manifest
├── package.json                   # Node.js dependencies
└── tsconfig.json                  # TypeScript configuration
```

### Making Changes

1. **Create a feature branch**
   ```bash
   git checkout -b feature/your-feature-name
   ```

2. **Make your changes**
   - Follow TypeScript best practices
   - Add appropriate error handling
   - Include logging for debugging
   - Update documentation if needed

3. **Test your changes**
   ```bash
   npm run build
   npm test
   npm run lint
   ```

4. **Package the extension**
   ```bash
   npm run package
   ```

## 🧪 Testing

### Unit Tests

```bash
# Run all tests
npm test

# Run tests in watch mode
npm run test:watch

# Run tests with coverage
npm run test:coverage
```

### Integration Testing

Test the extension with a real Azure DevOps pipeline:

1. **Create a test Azure DevOps project**
2. **Upload the extension** (.vsix file)
3. **Create a test pipeline** using the examples
4. **Verify functionality** with different configurations

### Manual Testing Checklist

- [ ] CLI installation works (npm and binary fallback)
- [ ] Authentication validation succeeds
- [ ] Repository import works with different Git providers
- [ ] Scan execution completes successfully
- [ ] Results export works in all formats
- [ ] Error handling provides clear messages
- [ ] Task outputs are set correctly
- [ ] Build protection (fail conditions) work as expected

## 📝 Code Standards

### TypeScript Guidelines

- Use strict TypeScript configuration
- Prefer explicit types over `any`
- Use meaningful variable and function names
- Add JSDoc comments for public methods
- Handle errors gracefully with appropriate error messages

### Error Handling

```typescript
// Good: Specific error with context
throw new Error(`Repository import failed: ${specificReason}`);

// Bad: Generic error
throw new Error('Something went wrong');
```

### Logging

```typescript
// Use structured logging with metadata
this.logger.info('Operation completed', { 
  operationId: 'scan-123',
  duration: 45,
  status: 'success'
});

// Use appropriate log levels
this.logger.debug('Debug information');  // Development only
this.logger.info('General information');  // Normal operation
this.logger.warning('Warning condition'); // Recoverable issues
this.logger.error('Error occurred');      // Failures
```

## 🔄 Release Process

### Version Management

We follow [Semantic Versioning](https://semver.org/):

- **MAJOR** version for incompatible API changes
- **MINOR** version for backwards-compatible functionality additions
- **PATCH** version for backwards-compatible bug fixes

### Release Steps

1. **Update version numbers**
   ```bash
   # Update package.json version
   npm version patch  # or minor/major
   
   # Update vss-extension.json version
   # Update task.json version
   ```

2. **Update changelog**
   ```bash
   # Add changes to CHANGELOG.md
   ```

3. **Create release**
   ```bash
   # Build and package
   npm run clean
   npm run build
   npm run package
   
   # Test the .vsix file
   # Upload to Azure DevOps Marketplace
   ```

## 🐛 Issue Reporting

When reporting issues, please include:

1. **Extension version**
2. **Azure DevOps agent information** (OS, Node.js version)
3. **Task configuration** (sanitize sensitive information)
4. **Error messages and logs**
5. **Steps to reproduce**

### Issue Template

```
**Extension Version:** 1.0.0
**Agent OS:** ubuntu-latest
**Node.js Version:** 18.x

**Task Configuration:**
```yaml
- task: CodeThreatSecurityScan@1
  inputs:
    scanTypes: 'sast,sca'
    # ... other inputs
```

**Error Message:**
```
[Error details here]
```

**Steps to Reproduce:**
1. Step 1
2. Step 2
3. Step 3

**Expected Behavior:**
What you expected to happen

**Actual Behavior:**
What actually happened
```

## 📚 Resources

- **Azure DevOps Extension Development**: https://docs.microsoft.com/en-us/azure/devops/extend/
- **Azure Pipelines Task Lib**: https://github.com/Microsoft/azure-pipelines-task-lib
- **CodeThreat CLI**: https://www.npmjs.com/package/@codethreat/appsec-cli
- **CodeThreat API**: https://docs.codethreat.com/api

## 🎯 Contribution Areas

We welcome contributions in these areas:

### High Priority
- **Error handling improvements**
- **Performance optimizations**
- **Additional output formats**
- **Enhanced logging and debugging**

### Medium Priority
- **UI improvements for task configuration**
- **Additional scan configuration options**
- **Integration with Azure DevOps security features**
- **Documentation enhancements**

### Future Enhancements
- **Custom scan templates**
- **Integration with Azure Security Center**
- **Advanced reporting features**
- **Webhook integrations**

## 🤝 Community

- **Discussions**: Use GitHub Discussions for questions and ideas
- **Issues**: Use GitHub Issues for bug reports and feature requests
- **Pull Requests**: Submit PRs for code contributions
- **Documentation**: Help improve documentation and examples

Thank you for contributing to making CodeThreat Azure DevOps Extension better! 🚀
