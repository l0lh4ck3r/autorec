import { Component } from "react";

// A rendering bug in one view shouldn't blank the whole dashboard: show what
// broke and a way back, and log the details to the browser console.
export default class ErrorBoundary extends Component {
  state = { error: null };

  static getDerivedStateFromError(error) {
    return { error };
  }

  componentDidCatch(error, info) {
    console.error("AutoRec view crashed:", error, info.componentStack);
  }

  componentDidUpdate(prev) {
    if (prev.resetKey !== this.props.resetKey && this.state.error) this.setState({ error: null });
  }

  render() {
    if (!this.state.error) return this.props.children;
    return (
      <div className="state error" role="alert">
        This view hit a display error ({this.state.error.message}). Your scan data is safe.{" "}
        <button type="button" className="filter-btn" onClick={() => this.setState({ error: null })}>Try again</button>
      </div>
    );
  }
}
