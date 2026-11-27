import JSZip from "jszip";
import { sha256Hex } from "@/lib/crypto";
import type { GeneratedConfigBundle } from "@/lib/types";

export interface VerifiedZipPackage {
  buffer: Buffer;
  filename: string;
  sha256: string;
  entries: string[];
  byteLength: number;
}

export async function buildVerifiedDeploymentZip(
  repoFullName: string,
  configs: GeneratedConfigBundle
): Promise<VerifiedZipPackage> {
  const zip = new JSZip();
  const slug = repoFullName.replace(/[^A-Za-z0-9_.-]+/g, "-");
  const root = zip.folder(`${slug}-deploydock`)!;

  const files: Array<[string, string]> = [
    ["Dockerfile", configs.dockerfile],
    ["docker-compose.yml", configs.dockerCompose],
    ["nginx.conf", configs.nginxConf],
    [".dockerignore", configs.dockerignore],
    [".env.example", configs.envExample],
    ["deploy.sh", configs.deploySh],
    ["README.md", configs.readmeMd],
  ];

  for (const [name, content] of files) {
    root.file(name, content);
  }

  const buffer = await zip.generateAsync({
    type: "nodebuffer",
    compression: "DEFLATE",
    compressionOptions: { level: 9 },
  });

  // Integrity verification: reload archive and verify every entry is readable and non-empty
  const verified = await JSZip.loadAsync(buffer);
  const entryNames: string[] = [];
  for (const [name] of files) {
    const fullEntryName = `${slug}-deploydock/${name}`;
    const entry = verified.file(fullEntryName);
    if (!entry) {
      throw new Error(`ZIP integrity check failed: missing ${fullEntryName}`);
    }
    const text = await entry.async("string");
    if (!text.length) {
      throw new Error(`ZIP integrity check failed: empty ${fullEntryName}`);
    }
    entryNames.push(fullEntryName);
  }

  return {
    buffer,
    filename: `${slug}-deploydock.zip`,
    sha256: sha256Hex(buffer),
    entries: entryNames,
    byteLength: buffer.byteLength,
  };
}
