import { createAdminOpsApi } from "@/lib/api/internal-client-admin-ops";
import { createAuthApi } from "@/lib/api/internal-client-auth";
import { createApiClientCore, type ApiResponse } from "@/lib/api/internal-client-core";
import { createLicenseeQrApi } from "@/lib/api/internal-client-licensee-qr";
import { createPrintingApi } from "@/lib/api/internal-client-printing";
import { createSupportIntakeApi } from "@/lib/api/internal-client-support-intake";
import { createVerifySupportApi } from "@/lib/api/internal-client-verify-support";

const core = createApiClientCore();

const apiClient = {
  setToken: core.setToken,
  getToken: core.getToken,
  logout: core.logout,
  onSessionRefresh: core.onSessionRefresh,
  ...createAuthApi(core),
  ...createLicenseeQrApi(core),
  ...createPrintingApi(core),
  ...createAdminOpsApi(core),
  ...createVerifySupportApi(core),
  ...createSupportIntakeApi(core),
};

export default apiClient;
export { apiClient };
export type { ApiResponse };
