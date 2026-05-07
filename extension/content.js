// KalasagAI content script
// Runs on every page to detect hidden threats

(function() {
  // Check for hidden payment forms
  const forms = document.querySelectorAll('form');
  const paymentKeywords = ['gcash', 'maya', 'paymaya', 'subscribe', 'payment', 'billing'];
  
  forms.forEach(form => {
    const formText = form.innerText.toLowerCase();
    const hasPayment = paymentKeywords.some(k => formText.includes(k));
    if (hasPayment) {
      chrome.runtime.sendMessage({ 
        type: 'PAYMENT_FORM_DETECTED',
        url: window.location.href 
      });
    }
  });
})();