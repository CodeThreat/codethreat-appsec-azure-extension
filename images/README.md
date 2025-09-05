# Extension Images

This directory contains the visual assets for the CodeThreat Azure DevOps Extension.

## Required Images

### Extension Icon
- **File**: `logo.png`
- **Size**: 128x128 pixels
- **Format**: PNG with transparency
- **Usage**: Extension marketplace listing and task icon

### Task Screenshots (Optional)
- **Files**: `screenshot-*.png`
- **Size**: Various sizes for marketplace gallery
- **Format**: PNG
- **Usage**: Marketplace gallery and documentation

## Image Guidelines

### Logo Requirements
- **Dimensions**: 128x128 pixels (required by Azure DevOps)
- **Format**: PNG with alpha channel support
- **Background**: Transparent
- **Style**: Professional, clear at small sizes
- **Branding**: Consistent with CodeThreat brand guidelines

### Screenshot Guidelines
- **Quality**: High resolution, clear and readable
- **Content**: Show task configuration UI and results
- **Context**: Include Azure DevOps pipeline context
- **Annotations**: Highlight key features and benefits

## Current Assets

```
images/
├── logo.png              # Extension icon (128x128)
├── screenshot-task.png   # Task configuration screenshot
├── screenshot-results.png # Results output screenshot
└── README.md             # This file
```

## Usage in Extension

The images are referenced in `vss-extension.json`:

```json
{
  "icons": {
    "default": "images/logo.png"
  },
  "screenshots": [
    {
      "path": "images/screenshot-task.png"
    },
    {
      "path": "images/screenshot-results.png"
    }
  ]
}
```

## Creating Images

### Logo Creation
1. Use CodeThreat brand colors and typography
2. Ensure readability at 32x32 pixel size (task list view)
3. Test on both light and dark Azure DevOps themes
4. Export as PNG with transparency

### Screenshot Creation
1. Use clean Azure DevOps pipeline configuration
2. Show realistic configuration values
3. Include context (pipeline name, project, etc.)
4. Highlight key features with annotations
5. Use consistent Azure DevOps theme (light recommended)

For brand guidelines and assets, contact the CodeThreat design team.
