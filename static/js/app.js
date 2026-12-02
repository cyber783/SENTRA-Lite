// Small helper used on every page.
// Any form with a data-confirm="..." attribute asks "Are you sure?" before it is sent.
document.addEventListener("submit", function (event) {
  var message = event.target.getAttribute("data-confirm");
  if (message && !window.confirm(message)) {
    event.preventDefault();
  }
});
