import { defineConfig } from "vite";
import pyodideAssets from "crypto-lab-hidden-bit/vite-pyodide";
import pythonKit from "crypto-lab-hidden-bit/vite-python-kit";

export default defineConfig({
  base: "/crypto-lab-ipsec-ike/",
  worker: { format: "es" as const },
  plugins: [
    pyodideAssets(),
    pythonKit({
      directory: "python",
      fileName: "ipsec-ike-python-kit.zip",
      prefix: "ipsec-ike-python-kit",
    }),
  ],
});
