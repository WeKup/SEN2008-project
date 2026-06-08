class JSShield {
    constructor() {
        this.threatSignatures = [
            /<script\b[^<]*(?:(?!<\/script>)<[^<]*)*<\/script>/gi,
            /javascript:/gi,
            /onerror\s*=/gi,
            /onload\s*=/gi,
            /eval\(/gi,
            /document\.cookie/gi
        ];
    }

    analyzeThreat(input) {
        let isThreat = false;

        this.threatSignatures.forEach(regex => {

            regex.lastIndex = 0;

            if (regex.test(input)) {
                isThreat = true;

                console.error("[JS-SHIELD] ALERT: DOM XSS injection detected!");
                console.warn("[JS-SHIELD] Blocked payload:", input);
            }
        });

        return isThreat;
    }

    sanitize(input) {
        if (typeof input !== 'string') return input;

        const threat = this.analyzeThreat(input);

        const map = {
            '&': '&amp;',
            '<': '&lt;',
            '>': '&gt;',
            '"': '&quot;',
            "'": '&#x27;',
            "/": '&#x2F;'
        };

        const reg = /[&<>"'/]/g;

        const cleaned = input.replace(reg, (match) => map[match]);

        return cleaned;
    }
}

const jsShield = new JSShield();