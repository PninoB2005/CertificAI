/**
 * Page registry for the app shell.
 *
 * Certificate pages (identity, list, detail, request, history) are implemented
 * in task 18 and re-exported here. The role-aware Dashboard and the admin
 * Administration page are implemented in task 30. The remaining pages are still
 * placeholder stubs replaced by later tasks:
 *  - Settings: task 31
 */
import { PagePlaceholder } from "./PagePlaceholder";

// Real certificate pages (task 18, R4.1 / R7 / R8.1 / R9.1).
export { default as DigitalIdentityPage } from "./certificates/DigitalIdentityPage";
export { default as CertificatesPage } from "./certificates/CertificatesPage";
export { default as CertificateDetailPage } from "./certificates/CertificateDetailPage";
export { default as RequestCertificatePage } from "./certificates/RequestCertificatePage";
export { default as HistoryPage } from "./certificates/HistoryPage";

// Real signing + verification pages (task 24, R11.4 / R12.3–R12.8, R12.10).
export { default as SignDocumentPage } from "./SignDocumentPage";
export { default as VerifySignaturePage } from "./VerifySignaturePage";

// Real Artificial Intelligence page (task 28, R13.5).
export { default as ArtificialIntelligencePage } from "./ArtificialIntelligencePage";

// Real dashboards + administration (task 30, R14 / R15 / R16.3).
export { default as DashboardPage } from "./dashboard/DashboardPage";
export { default as AdministrationPage } from "./AdministrationPage";

// Placeholder stubs for pages implemented in later tasks.
export const SettingsPage = () => <PagePlaceholder title="Settings" />;
export const NotFoundPage = () => <PagePlaceholder title="Page not found" />;
