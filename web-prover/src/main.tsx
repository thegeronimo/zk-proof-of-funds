import { createRoot } from "react-dom/client";
import App from "./ui/App";
import "./ui/styles.css";

// Deliberately not wrapped in <StrictMode>: its double-invoked effects would start the
// published-root read and the list download twice, and spin up the proving worker twice.
createRoot(document.getElementById("root") as HTMLElement).render(<App />);
