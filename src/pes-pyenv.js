'use strict';

const { execFileSync } = require('child_process');

let _cachedPython = null;
let _cachedExecutable = null;

function getPythonBin() {
  if (_cachedPython) return _cachedPython;
  if (process.env.PYTHON_BIN) {
    _cachedPython = process.env.PYTHON_BIN;
    return _cachedPython;
  }
  const candidates = process.platform === 'win32'
    ? ['python', 'py', 'python3']
    : ['python3', 'python'];

  for (const cmd of candidates) {
    try {
      execFileSync(cmd, ['--version'], { stdio: 'ignore' });
      _cachedPython = cmd;
      return cmd;
    } catch {}
  }
  throw new Error('Python not found. Please install Python 3.10+ or set the PYTHON_BIN environment variable.');
}

function getPythonExecutable() {
  if (_cachedExecutable) return _cachedExecutable;
  // Windows CreateProcess with lpApplicationName does not search PATH. Resolve
  // launchers such as "python" or "py" before entering the Job Object guard.
  const executable = execFileSync(getPythonBin(), ['-c', 'import os,sys;print(os.path.abspath(sys.executable))'], {
    encoding: 'utf8', timeout: 5000, maxBuffer: 65536, windowsHide: true,
  }).trim();
  if (!require('path').isAbsolute(executable) || !require('fs').statSync(executable).isFile()) {
    throw new Error('Python did not resolve to a local executable');
  }
  _cachedExecutable = executable;
  return executable;
}

module.exports = { getPythonBin, getPythonExecutable };
