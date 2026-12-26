const fs = require("node:fs");
const { dkimVerify } = require("mailauth/lib/dkim/verify");
const { evaluateDmarc } = require("mailauth/lib/dmarc/verify");

async function judge({ wire, keys }) {
    const resolver = async owner => {
        const name = owner.toLowerCase().replace(/\.$/, "");
        if (name.startsWith("_dmarc.")) return [["v=DMARC1; p=reject; adkim=s"]];
        if (!keys[name]) throw new Error("unplanned query");
        return [[keys[name]]];
    };
    const { headerFrom, fromFields, fromSyntax, results } = await dkimVerify(Buffer.from(wire, "base64"), { resolver });
    const dkimDomains = results.filter(r => r.status.result === "pass").map(r => ({ domain: r.signingDomain }));
    const { response } = await evaluateDmarc({ headerFrom, fromFields, fromSyntax, dkimDomains, resolver, strict: true });
    return [results[0]?.status.result, response?.status?.result || "unreadable"];
}

async function main() {
    for (const row of JSON.parse(fs.readFileSync(0, "utf8"))) {
        console.log(JSON.stringify(await judge(row)));
    }
}

main().catch(error => {
    console.error(error);
    process.exitCode = 1;
});
