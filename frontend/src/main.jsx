import React from "react";
import ReactDOM from "react-dom/client";
import App from "./App.jsx";
import TokenGate from "./components/TokenGate.jsx";
import "./index.css";

ReactDOM.createRoot(document.getElementById("root")).render(
  <React.StrictMode>
    <TokenGate>
      <App />
    </TokenGate>
  </React.StrictMode>
);
