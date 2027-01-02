import { exec } from "node:child_process";

export function executeExportCommand(format: string, outputName: string): Promise<string> {
  const command = `wkhtmltopdf --format ${format} /var/exports/${outputName}`;
  return new Promise((resolve, reject) => {
    exec(command, (error, stdout) => {
      if (error) {
        reject(error);
        return;
      }
      resolve(stdout);
    });
  });
}
