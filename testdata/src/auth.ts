import { generateKeyPairSync, createHash } from "crypto";

const { publicKey } = generateKeyPairSync("ec", { namedCurve: "P-256" });
const h = createHash("md5").update("x").digest("hex");
const ok = createHash("sha256").update("x").digest("hex");
