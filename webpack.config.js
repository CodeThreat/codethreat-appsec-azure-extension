const path = require('path');

module.exports = {
  target: 'node',
  mode: 'production',
  entry: './dist/CodeThreatSecurityScan/index.js',
  output: {
    path: path.resolve(__dirname, 'dist/CodeThreatSecurityScan'),
    filename: 'index.js',
    library: {
      type: 'commonjs2'
    }
  },
  externals: {
    // Don't bundle these - they're provided by Azure DevOps agent
    'azure-devops-node-api': 'azure-devops-node-api'
  },
  resolve: {
    extensions: ['.js', '.json']
  },
  node: {
    __dirname: false,
    __filename: false
  },
  optimization: {
    minimize: true
  },
  stats: {
    warnings: false
  }
};
