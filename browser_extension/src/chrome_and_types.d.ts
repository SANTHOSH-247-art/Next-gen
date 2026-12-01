// Ambient type declarations for Chrome Manifest V3 APIs & PrivacyGuard Bridge payloads

interface PGMatchSafe {
  category: string;
  masked_hint: string;
  confidence: number;
  detector_source: string;
}

interface PGRiskInfo {
  score: number;
  severity: string;
  summary: string;
}

interface PGScanResponse {
  supported?: boolean;
  blocked?: boolean;
  scanner_failed?: boolean;
  has_sensitive_data?: boolean;
  detected_categories?: string[];
  total_detections?: number;
  faces_detected?: number;
  matches?: PGMatchSafe[];
  risk?: PGRiskInfo;
  sanitized_text?: string;
  sanitized_filename?: string;
  sanitized_file_b64?: string;
  warning?: string;
  error?: string;
  bridge_unreachable?: boolean;
}

declare const chrome: {
  runtime: {
    getURL(path: string): string;
    sendMessage(message: Record<string, unknown>, callback?: (response: any) => void): void;
    onMessage: {
      addListener(
        callback: (
          message: any,
          sender: any,
          sendResponse: (response?: any) => void
        ) => boolean | void
      ): void;
    };
    onInstalled: {
      addListener(callback: () => void): void;
    };
    lastError?: { message?: string };
  };
  storage: {
    local: {
      get(keys: string[] | Record<string, unknown>, callback: (items: Record<string, any>) => void): void;
      set(items: Record<string, unknown>, callback?: () => void): void;
    };
  };
  tabs: {
    query(queryInfo: { active: boolean; currentWindow: boolean }, callback: (tabs: Array<{ id?: number; url?: string }>) => void): void;
  };
  alarms: {
    create(name: string, alarmInfo: { periodInMinutes: number }): void;
    onAlarm: {
      addListener(callback: (alarm: { name: string }) => void): void;
    };
  };
};
