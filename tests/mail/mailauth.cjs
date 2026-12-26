const fs = require("node:fs");
const { dkimVerify } = require("mailauth/lib/dkim/verify");

async function examine(cases) {
    for (const { name, wire, keys } of cases) {
        const resolver = async (owner) => [[keys[owner.toLowerCase().replace(/\.$/, "")]]];
        const { results } = await dkimVerify(Buffer.from(wire, "latin1"), { resolver });
        for (const verdict of results) {
            console.log(JSON.stringify({
                name,
                status: verdict.status.result,
                covered: verdict.canonBodyLength,
                total: verdict.canonBodyLengthTotal,
                fields: verdict.signingHeaders?.headers,
            }));
        }
    }
}

examine(JSON.parse(fs.readFileSync(0, "utf8"))).catch(error => {
    console.error(error);
    process.exitCode = 1;
});
