import type { NextConfig } from "next";

const config: NextConfig = {
  output: "export",
  devIndicators: false,
  experimental: { useTypeScriptCli: false },
};
export default config;
