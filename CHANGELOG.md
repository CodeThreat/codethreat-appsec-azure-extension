# Changelog

All notable changes to the CodeThreat Azure DevOps Extension will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.0.0] - 2024-01-XX

### Added
- ✅ **Initial Release**: Professional Azure DevOps extension for CodeThreat security scanning
- ✅ **CLI Integration**: Uses `@codethreat/appsec-cli` for consistent behavior across platforms
- ✅ **Multi-Architecture Support**: Supports amd64 and arm64 for comprehensive platform coverage
- ✅ **On-Premises Compatibility**: Binary distribution support for air-gapped environments
- ✅ **Comprehensive Scan Types**: SAST, SCA, Secrets Detection, Infrastructure as Code
- ✅ **Multiple Output Formats**: JSON, SARIF, JUnit, CSV, XML
- ✅ **Build Protection**: Configurable failure conditions for CI/CD
- ✅ **Professional UX**: Organized input groups and comprehensive help text
- ✅ **Rich Task Outputs**: 8+ pipeline variables for downstream integration
- ✅ **Robust Error Handling**: Detailed error messages with actionable guidance
- ✅ **Smart CLI Installation**: NPM → Binary fallback strategy
- ✅ **Synchronous Scanning**: Wait for completion with configurable timeout/polling
- ✅ **Repository Auto-Import**: Automatic repository import from build context
- ✅ **Professional Documentation**: Complete README with examples and troubleshooting

### Features
- **Authentication**: Secure API key validation with organization context
- **Repository Management**: Auto-import from Azure DevOps build context
- **Scan Configuration**: Flexible scan type selection and timing options
- **Output Configuration**: Multiple export formats with custom file paths
- **Build Integration**: Native Azure DevOps test result publishing
- **Advanced Options**: Verbose logging, custom CLI versions, skip options
- **Environment Support**: Development, staging, production, on-premises

### Examples
- **Basic Pipeline**: Simple security scan with essential configuration
- **Advanced Pipeline**: Multi-stage pipeline with quality gates and deployment
- **On-Premises**: Air-gapped and corporate network configurations
- **Conditional Scanning**: Branch-specific and event-triggered scans

### Technical Implementation
- **TypeScript**: Full type safety with strict configuration
- **Azure Pipelines Task Lib**: Native Azure DevOps integration
- **Professional Logging**: Structured logging with debug support
- **Error Boundaries**: Comprehensive error handling and recovery
- **Input Validation**: Robust input parsing and validation
- **CLI Abstraction**: Clean abstraction over CLI operations

### Documentation
- **README**: Comprehensive usage guide with examples
- **CONTRIBUTING**: Development and contribution guidelines
- **Examples**: Real-world pipeline configurations
- **Troubleshooting**: Common issues and solutions

## [Unreleased]

### Planned Features
- **Azure Security Center Integration**: Native Azure security dashboard integration
- **Custom Scan Templates**: Pre-configured scan templates for different project types
- **Enhanced Reporting**: Rich HTML reports with detailed analysis
- **Webhook Integration**: Real-time notifications and integrations
- **Performance Metrics**: Scan performance tracking and optimization
- **Multi-Repository Support**: Batch scanning for monorepos
- **Custom Rules**: Organization-specific security rule configuration

### Improvements
- **UI Enhancements**: Improved task configuration interface
- **Performance Optimization**: Faster CLI installation and execution
- **Enhanced Caching**: Intelligent caching for repeated operations
- **Better Error Messages**: More specific and actionable error guidance
- **Extended Platform Support**: Additional Azure DevOps agent types

---

## Version History

| Version | Release Date | Key Features |
|---------|--------------|--------------|
| 1.0.0 | 2024-01-XX | Initial release with complete CLI integration |

## Migration Guide

### From Direct API Usage

If you were previously using direct API calls in your Azure DevOps pipelines:

**Before (Direct API)**:
```yaml
- script: |
    curl -X POST "https://api.codethreat.com/api/v1/scans/run" \
      -H "X-API-Key: $(CODETHREAT_API_KEY)" \
      -d '{"repositoryId": "repo-123", "scanTypes": ["sast"]}'
```

**After (Extension)**:
```yaml
- task: CodeThreatSecurityScan@1
  inputs:
    apiKey: '$(CODETHREAT_API_KEY)'
    serverUrl: '$(CODETHREAT_SERVER_URL)'
    scanTypes: 'sast'
```

### Benefits of Migration
- ✅ **Simplified Configuration**: No manual API calls or JSON formatting
- ✅ **Better Error Handling**: Clear error messages and troubleshooting guidance
- ✅ **Native Integration**: Proper Azure DevOps task with inputs/outputs
- ✅ **On-Premises Support**: Works in air-gapped environments
- ✅ **Consistent Behavior**: Same CLI interface across all CI/CD platforms

---

For more information, see our [documentation](https://docs.codethreat.com/azure-devops) or [contact support](https://support.codethreat.com).
