
class NetworkGeminiAdapter {
    /**
     * @param {object} mainGeminiService - the singleton from url-analyzer/backend/geminiService
     */
    constructor(mainGeminiService) {
        this._main   = mainGeminiService;
        this.enabled = mainGeminiService.enabled;
    }

    canMakeRequest() {
        return this._main.canMakeRequest();
    }

    async executeWithFallback(prompt) {
        return this._main.executeWithFallback(prompt);
    }

    async analyzeIPNetwork(ip, ipType) {
        return this._main.analyzeIPNetwork(ip, ipType);
    }

    async analyzeDNSNetwork(domain, records, findings) {
        return this._main.analyzeDNSNetwork(domain, records, findings);
    }

    async analyzeSSLNetwork(url, certificate, findings) {
        return this._main.analyzeSSLNetwork(url, certificate, findings);
    }

    async analyzeHeadersNetwork(url, headers, findings) {
        return this._main.analyzeHeadersNetwork(url, headers, findings);
    }

    getStatus() {
        return this._main.getStatus();
    }
}

module.exports = NetworkGeminiAdapter;

