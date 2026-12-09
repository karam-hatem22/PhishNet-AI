'use strict';
require('dotenv').config();

const { GoogleGenerativeAI } = require('@google/generative-ai');

class GeminiService {
  constructor() {
    this.primaryApiKey = process.env.GEMINI_API_KEY;
    this.fallbackApiKey = process.env.GEMINI_API_KEY_FALLBACK;
    this.fallbackApiKey2 = process.env.GEMINI_API_KEY_FALLBACK_2;
    this.fallbackApiKey3 = process.env.GEMINI_API_KEY_FALLBACK_3;
    this.enabled = process.env.GEMINI_ENABLED === 'true';
    this.isAvailable = false;
    this.usingFallback = false;
    this.requestCount = 0;
    this.dailyLimit = 1500;

    if (this.enabled && this.primaryApiKey) {
      this.isAvailable = true;
      console.log('Gemini AI initialized successfully');
    }
  }

  async executeWithFallback(prompt) {
    const modelName = process.env.GEMINI_MODEL || 'gemini-2.0-flash';
    // Use valid models available in the environment, falling back to 2.5-flash and 2.0-flash-lite
    const modelsToTry = [modelName, 'gemini-2.5-flash', 'gemini-2.0-flash-lite', 'gemini-flash-latest'];

    const keyMap = [
      { key: process.env.GEMINI_API_KEY, name: 'Primary' },
      { key: process.env.GEMINI_API_KEY_FALLBACK, name: 'Fallback 1' },
      { key: process.env.GEMINI_API_KEY_FALLBACK_2, name: 'Fallback 2' },
      { key: process.env.GEMINI_API_KEY_FALLBACK_3, name: 'Fallback 3' },
      { key: process.env.GEMINI_API_KEY_FALLBACK_4, name: 'Fallback 4' },
      { key: process.env.GEMINI_API_KEY_FALLBACK_5, name: 'Fallback 5' },
      { key: process.env.GEMINI_API_KEY_FALLBACK_6, name: 'Fallback 6' },
      { key: process.env.GEMINI_API_KEY_FALLBACK_7, name: 'Fallback 7' },
      { key: process.env.GEMINI_API_KEY_FALLBACK_8, name: 'Fallback 8' },
      { key: process.env.GEMINI_API_KEY_FALLBACK_9, name: 'Fallback 9' },
      { key: process.env.GEMINI_API_KEY_FALLBACK_10, name: 'Fallback 10' }
    ].filter(k => k.key);

    let lastError = null;

    // Iterate through models first. This way, if a model (like 2.0-flash) has limit 0,
    // we quickly fail all keys for that model and move on to the next model (e.g. 1.5-flash).
    for (const model of modelsToTry) {
      for (const keyObj of keyMap) {
        try {
          const genAI = new GoogleGenerativeAI(keyObj.key);
          const genModel = genAI.getGenerativeModel({
            model,
            generationConfig: { 
              temperature: 0.0,
              responseMimeType: "application/json" // Force strict JSON to prevent inaccurate parsing
            }
          });
          const result = await genModel.generateContent(prompt);
          const response = result.response.text();

          if (response) {
            this.requestCount++;
            this.usingFallback = keyObj.name !== 'Primary';
            console.log(` AI success with ${keyObj.name} key on ${model}`);
            return response;
          }
        } catch (error) {
          lastError = error;
          const isQuota = error.message.includes('429') || error.message.includes('Quota');
          if (isQuota) {
            console.warn(` Quota exceeded for ${keyObj.name} on ${model}, trying next...`);
          } else {
            console.warn(` Error with ${keyObj.name} on ${model}: ${error.message}`);
          }
        }
      }
    }

    throw lastError || new Error('All AI keys/models failed');
  }

  async analyzeURL(url) {
    const prompt = `أنت خبير أمن سيبراني متقدم. حلل هذا الرابط بدقة:

الرابط: ${url}

قدم تحليل شامل بتنسيق JSON فقط (بدون أي نص إضافي):
{
  "verdict": "clean أو suspicious أو malicious",
  "confidence": 0-100,
  "threats": [
    {
      "type": "نوع التهديد",
      "severity": "low أو medium أو high أو critical",
      "description": "وصف مفصل"
    }
  ],
  "patterns": [
    {
      "pattern": "النمط المشبوه",
      "severity": "low أو medium أو high",
      "reason": "السبب"
    }
  ],
  "explanation": "تفسير مفصل بالعربية",
  "recommendations": ["إجراء 1", "إجراء 2"]
}`;

    try {
      const response = await this.executeWithFallback(prompt);
      const jsonMatch = response.match(/\{[\s\S]*\}/);
      if (jsonMatch) {
        return {
          ...JSON.parse(jsonMatch[0]),
          source: 'gemini-ai',
          usingFallback: this.usingFallback,
          timestamp: new Date().toISOString()
        };
      }
      throw new Error('Invalid response format');
    } catch (error) {
      console.error('Gemini URL analysis error:', error.message);
      throw error;
    }
  }

  async analyzeFile(fileInfo) {
    const prompt = `أنت خبير أمن سيبراني متقدم متخصص في تحليل البرامج الضارة. حلل هذا الملف:

اسم الملف: ${fileInfo.name}
حجم الملف: ${fileInfo.size} بايت
امتداد الملف: ${fileInfo.extension}
نوع MIME: ${fileInfo.mimetype}
يحتوي على ترويسة MZ (ملف تنفيذي ويندوز): ${fileInfo.hasMZ ? 'نعم' : 'لا'}
يحتوي على ترويسة ELF (ملف تنفيذي لينكس): ${fileInfo.hasELF ? 'نعم' : 'لا'}
أول 64 بايت (بالنظام الست عشري): ${fileInfo.headerHex}
محتوى مستخرج من الملف (نصوص أو أكواد أو سلاسل مشبوهة):
${fileInfo.extractedContent || 'غير متوفر'}

قدم تحليل شامل بتنسيق JSON فقط (بدون أي نص إضافي):
{
  "verdict": "clean أو suspicious أو malicious",
  "confidence": 0-100,
  "threats": [
    {
      "type": "نوع التهديد",
      "severity": "low أو medium أو high أو critical",
      "description": "وصف مفصل"
    }
  ],
  "explanation": "تفسير مفصل بالعربية",
  "recommendations": ["إجراء 1", "إجراء 2"]
}`;

    try {
      const response = await this.executeWithFallback(prompt);
      const jsonMatch = response.match(/\{[\s\S]*\}/);
      if (jsonMatch) {
        return {
          ...JSON.parse(jsonMatch[0]),
          source: 'gemini-ai',
          usingFallback: this.usingFallback,
          timestamp: new Date().toISOString()
        };
      }
      throw new Error('Invalid response format');
    } catch (error) {
      console.error('Gemini File analysis error:', error.message);
      throw error;
    }
  }

  async analyzeIPNetwork(ip, ipType) {
    const prompt = `أنت خبير أمن شبكات متقدم. حلل عنوان الـ IP هذا بدقة:

عنوان الـ IP: ${ip}
النوع: ${ipType}

قدم تحليل شامل بتنسيق JSON فقط (بدون أي نص إضافي):
{
  "verdict": "clean أو suspicious أو malicious",
  "confidence": 0-100,
  "threats": [
    {
      "type": "نوع التهديد",
      "severity": "low أو medium أو high أو critical",
      "description": "وصف مفصل"
    }
  ],
  "patterns": [
    {
      "pattern": "السلوك المشبوه",
      "severity": "low أو medium أو high",
      "reason": "السبب"
    }
  ],
  "explanation": "تفسير مفصل بالعربية لسمعة هذا الـ IP والنتائج",
  "recommendations": ["إجراء 1", "إجراء 2"],
  "ipInfo": {
    "possibleRegion": "المنطقة الجغرافية المحتملة",
    "ipClass": "Class A/B/C أو IPv6"
  }
}`;
    try {
      const response = await this.executeWithFallback(prompt);
      const jsonMatch = response.match(/\{[\s\S]*\}/);
      if (jsonMatch) {
        return {
          ...JSON.parse(jsonMatch[0]),
          source: 'gemini-ai',
          usingFallback: this.usingFallback,
          timestamp: new Date().toISOString()
        };
      }
      throw new Error('Invalid response format');
    } catch (error) {
      console.error('Gemini IP analysis error:', error.message);
      throw error;
    }
  }

  async analyzeDNSNetwork(domain, records, findings) {
    const prompt = `أنت خبير أمن شبكات متقدم. حلل سجلات الـ DNS الخاصة بهذا النطاق: ${domain}

السجلات:
${JSON.stringify(records, null, 2)}

الملاحظات الأولية المستخرجة:
${findings.join('\n')}

قيّم الوضع الأمني لهذه السجلات بدقة (مثل وجود حماية SPF/DMARC، سمعة خوادم الأسماء، وأي سجلات مريبة).
قدم تحليل شامل بتنسيق JSON فقط (بدون أي نص إضافي):
{
  "verdict": "clean أو suspicious أو malicious",
  "confidence": 0-100,
  "threats": [
    {
      "type": "نوع التهديد",
      "severity": "low أو medium أو high أو critical",
      "description": "وصف مفصل"
    }
  ],
  "explanation": "تفسير مفصل بالعربية للنتائج الأمنية",
  "recommendations": ["توصية 1", "توصية 2"]
}`;
    try {
      const response = await this.executeWithFallback(prompt);
      const jsonMatch = response.match(/\{[\s\S]*\}/);
      if (jsonMatch) {
        return {
          ...JSON.parse(jsonMatch[0]),
          source: 'gemini-ai',
          usingFallback: this.usingFallback,
          timestamp: new Date().toISOString()
        };
      }
      throw new Error('Invalid response format');
    } catch (error) {
      console.error('Gemini DNS analysis error:', error.message);
      throw error;
    }
  }

  async analyzeSSLNetwork(url, certificate, findings) {
    const prompt = `أنت خبير أمن ويب متقدم. حلل شهادة الـ SSL الخاصة بهذا الرابط: ${url}

تفاصيل الشهادة:
${JSON.stringify(certificate, null, 2)}

الملاحظات الأولية المستخرجة:
${findings.join('\n')}

قيّم مدى موثوقية الشهادة، جهة الإصدار، وأي شذوذ (مثل شهادات منتهية أو ذاتية التوقيع لمواقع عامة).
قدم تحليل شامل بتنسيق JSON فقط (بدون أي نص إضافي):
{
  "verdict": "clean أو suspicious أو malicious",
  "confidence": 0-100,
  "threats": [
    {
      "type": "نوع التهديد",
      "severity": "low أو medium أو high أو critical",
      "description": "وصف مفصل"
    }
  ],
  "explanation": "تفسير مفصل بالعربية لحالة الشهادة",
  "certType": "DV أو OV أو EV أو Self-Signed أو Unknown",
  "recommendations": ["توصية 1", "توصية 2"]
}`;
    try {
      const response = await this.executeWithFallback(prompt);
      const jsonMatch = response.match(/\{[\s\S]*\}/);
      if (jsonMatch) {
        return {
          ...JSON.parse(jsonMatch[0]),
          source: 'gemini-ai',
          usingFallback: this.usingFallback,
          timestamp: new Date().toISOString()
        };
      }
      throw new Error('Invalid response format');
    } catch (error) {
      console.error('Gemini SSL analysis error:', error.message);
      throw error;
    }
  }

  async analyzeHeadersNetwork(url, headers, findings) {
    const prompt = `أنت خبير أمن ويب متقدم. حلل ترويسات الأمان (Security Headers) الخاصة بهذا الرابط: ${url}

الترويسات الموجودة:
${JSON.stringify(headers, null, 2)}

الملاحظات الأولية المستخرجة:
${findings.join('\n')}

قيّم مدى قوة الترويسات الأمنية وأي ترويسات ناقصة أو تكوينات خاطئة.
تأكد من توضيح أن نقص هذه الترويسات (مثل موقع جامعة قديم) لا يعني أن الموقع "وهمي" أو "احتيالي"، بل يعني فقط ضعف في إعدادات الخادم (Server Hardening).
قدم تحليل شامل بتنسيق JSON فقط (بدون أي نص إضافي):
{
  "verdict": "vulnerable أو secure",
  "confidence": 0-100,
  "explanation": "تفسير مفصل بالعربية يوضح بوضوح أن التقييم المنخفض هنا يخص إعدادات السيرفر فقط ولا يعني أن الموقع مزيف.",
  "recommendations": ["توصية 1", "توصية 2"]
}`;
    try {
      const response = await this.executeWithFallback(prompt);
      const jsonMatch = response.match(/\{[\s\S]*\}/);
      if (jsonMatch) {
        return {
          ...JSON.parse(jsonMatch[0]),
          source: 'gemini-ai',
          usingFallback: this.usingFallback,
          timestamp: new Date().toISOString()
        };
      }
      throw new Error('Invalid response format');
    } catch (error) {
      console.error('Gemini Headers analysis error:', error.message);
      throw error;
    }
  }

  async analyzeText(text) {
    const prompt = `حلل هذا النص للكشف عن محتوى احتيالي أو مشبوه:

النص: ${text}

قدم تحليل أمني شامل بتنسيق JSON فقط (بدون أي نص إضافي):
{
  "verdict": "clean أو suspicious أو malicious",
  "riskScore": 0-100,
  "confidence": 0-100,
  "threats": [
    {
      "type": "نوع التهديد",
      "severity": "low أو medium أو high",
      "description": "وصف التهديد"
    }
  ],
  "suspiciousPatterns": ["نمط مشبوه 1", "نمط مشبوه 2"],
  "explanation": "تفسير مفصل بالعربية",
  "recommendations": ["إجراء 1", "إجراء 2"]
}`;

    try {
      const response = await this.executeWithFallback(prompt);
      const jsonMatch = response.match(/\{[\s\S]*\}/);
      if (jsonMatch) {
        return {
          ...JSON.parse(jsonMatch[0]),
          source: 'gemini-ai',
          usingFallback: this.usingFallback,
          timestamp: new Date().toISOString()
        };
      }
      throw new Error('Invalid response format');
    } catch (error) {
      console.error('Gemini Text analysis error:', error.message);
      throw error;
    }
  }

  canMakeRequest() {
    return this.isAvailable && this.enabled && this.requestCount < this.dailyLimit;
  }

  getStatus() {
    return {
      enabled: this.enabled,
      available: this.isAvailable,
      usingFallback: this.usingFallback,
      requestsUsed: this.requestCount,
      requestsRemaining: this.dailyLimit - this.requestCount,
      dailyLimit: this.dailyLimit
    };
  }
}

module.exports = new GeminiService();
